// `version.toml` relies on `rust/app-cases/rust-anything.json` normalizers for ADR-006/ADR-011
// branding (`Mahoro v1.19.34 ... with rustc ...`), which `trycmd` does not apply. It is verified
// by both `rust-anything app replay` (20/20) and `version_banner_follows_adr_006_and_011` below.
#[test]
fn recorded_cases() {
    trycmd::TestCases::new()
        .register_bin("mihomo", std::path::Path::new(env!("CARGO_BIN_EXE_mihomo")))
        .case("../app-cases/*.toml")
        .skip("../app-cases/version.toml");
}

#[test]
fn version_banner_follows_adr_006_and_011() {
    let bin = env!("CARGO_BIN_EXE_mihomo");
    let out = std::process::Command::new(bin)
        .arg("-v")
        .output()
        .expect("run lifted mihomo -v");
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    assert!(
        lines[0].starts_with(&format!("Mahoro v{} ", env!("CARGO_PKG_VERSION"))),
        "{stdout}"
    );
    assert!(lines[0].contains(" with rustc "), "{stdout}");
    assert_eq!(lines[1], "Use tags: with_gvisor, no_tailscale, no_zerotier");

    let compat = std::process::Command::new(bin)
        .arg("--compat-version")
        .output()
        .expect("run lifted mihomo --compat-version");
    assert!(compat.status.success(), "{compat:?}");
    let compat_stdout = String::from_utf8(compat.stdout).expect("utf8 compat stdout");
    assert_eq!(compat_stdout, stdout.replacen("Mahoro ", "Mihomo Meta ", 1));
}
