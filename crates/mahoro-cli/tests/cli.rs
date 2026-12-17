#[test]
fn cli_cases() {
    trycmd::TestCases::new()
        .register_bin("mahoro", std::path::Path::new(env!("CARGO_BIN_EXE_mahoro")))
        .case("tests/cases/*.toml");
}

#[test]
fn version_and_compatibility_banners() {
    let bin = env!("CARGO_BIN_EXE_mahoro");
    let out = std::process::Command::new(bin)
        .arg("-v")
        .output()
        .expect("run mahoro -v");
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    assert!(
        lines[0].starts_with(&format!("Mahoro v{} ", env!("CARGO_PKG_VERSION"))),
        "{stdout}"
    );
    assert!(lines[0].contains(" with rustc "), "{stdout}");
    let mut tags = mahoro_core::feature_tags();
    tags.extend(mahoro_tls::feature_tags());
    tags.extend(mahoro_outbound::feature_tags());
    assert_eq!(lines[1], format!("Use tags: {}", tags.join(", ")));

    let compat = std::process::Command::new(bin)
        .arg("--compat-version")
        .output()
        .expect("run mahoro --compat-version");
    assert!(compat.status.success(), "{compat:?}");
    let compat_stdout = String::from_utf8(compat.stdout).expect("utf8 compat stdout");
    assert_eq!(compat_stdout, stdout.replacen("Mahoro ", "Mihomo Meta ", 1));
}
