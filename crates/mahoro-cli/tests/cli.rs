use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use snapbox::{Assert, Data, Redactions, cmd::Command, dir};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    bin: Binary,
    args: Vec<String>,
    fs: Filesystem,
    status: Status,
    #[serde(default)]
    env: Environment,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binary {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filesystem {
    base: Option<PathBuf>,
    sandbox: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    code: i32,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Environment {
    add: BTreeMap<String, String>,
}

#[test]
fn cli_cases() {
    let mut cases: Vec<_> = std::fs::read_dir("tests/cases")
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "toml"))
        .collect();
    assert!(!cases.is_empty());
    cases.sort_unstable();
    for path in cases {
        eprintln!("running {}", path.display());
        run_case(&path);
    }
}

fn run_case(path: &Path) {
    let case: Case = toml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(case.bin.name, "mahoro");
    assert!(case.fs.sandbox);
    let sandbox = dir::DirRoot::mutable_temp().unwrap();
    let cwd = sandbox.path().unwrap();
    if let Some(base) = case.fs.base {
        dir::copy_template(path.parent().unwrap().join(base), cwd).unwrap();
    }

    let mut redactions = Redactions::default();
    redactions.insert("[CWD]", cwd.to_owned()).unwrap();
    let check = Assert::new().redact_with(redactions);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mahoro"))
        .with_assert(check.clone())
        .current_dir(cwd)
        .args(case.args)
        .envs(case.env.add);
    let stdin = path.with_extension("stdin");
    if stdin.try_exists().unwrap() {
        cmd = cmd.stdin(Data::read_from(&stdin, None));
    }
    cmd.assert()
        .code(case.status.code)
        .stdout_eq(Data::read_from(&path.with_extension("stdout"), None))
        .stderr_eq(Data::read_from(&path.with_extension("stderr"), None));
    let expected = path.with_extension("out");
    if expected.try_exists().unwrap() {
        check.subset_matches(expected, cwd);
    }
    sandbox.close().unwrap();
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
