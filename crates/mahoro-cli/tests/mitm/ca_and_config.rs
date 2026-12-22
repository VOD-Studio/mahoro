use std::process::Command;

use crate::common::bin;

#[test]
fn generate_mitm_ca_outputs_valid_root_ca_and_respects_force() {
    use mahoro_tls::ca::parse_pem_keypair;
    use x509_parser::prelude::{BasicConstraints, ParsedExtension};

    let dir = tempfile::tempdir().unwrap();
    let out = Command::new(bin())
        .args(["generate", "mitm-ca", "-d"])
        .arg(dir.path())
        .output()
        .expect("run mahoro generate mitm-ca");
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Certificate:"), "{stdout}");
    assert!(stdout.contains("PrivateKey:"), "{stdout}");
    assert!(
        stdout.contains("CommonName: Mahoro MITM Root CA"),
        "{stdout}"
    );
    let first_sha = stdout
        .lines()
        .find_map(|line| line.strip_prefix("SHA256: "))
        .expect("SHA256 line")
        .to_owned();
    assert_eq!(first_sha.len(), 64);

    let cert_path = dir.path().join("mitm-ca.crt");
    let key_path = dir.path().join("mitm-ca.key");
    let cert_pem = std::fs::read(&cert_path).unwrap();
    let key_pem = std::fs::read(&key_path).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "expected 0600 key mode, got {mode:o}");
    }

    let (certs, _) = parse_pem_keypair(&cert_pem, &key_pem).expect("valid PEM pair");
    let (_, cert) = x509_parser::parse_x509_certificate(certs[0].as_ref()).expect("parse X.509");
    assert_eq!(
        cert.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.10045.4.3.2"
    );
    let bc = cert.basic_constraints().unwrap().unwrap();
    assert_eq!(
        bc.value,
        &BasicConstraints {
            ca: true,
            path_len_constraint: Some(0),
        }
    );
    let ku = cert.key_usage().unwrap().unwrap();
    assert!(ku.value.key_cert_sign());
    assert!(ku.value.crl_sign());
    assert!(cert.extensions().iter().any(|ext| matches!(
        ext.parsed_extension(),
        ParsedExtension::SubjectKeyIdentifier(_)
    )));

    // Refuses overwrite without --force.
    let again = Command::new(bin())
        .args(["generate", "mitm-ca", "-d"])
        .arg(dir.path())
        .output()
        .unwrap();
    assert!(!again.status.success());

    // Overwrites with --force and yields a fresh CA.
    let forced = Command::new(bin())
        .args(["generate", "mitm-ca", "-d"])
        .arg(dir.path())
        .arg("--force")
        .output()
        .unwrap();
    assert!(forced.status.success());
    let forced_stdout = String::from_utf8(forced.stdout).unwrap();
    let second_sha = forced_stdout
        .lines()
        .find_map(|line| line.strip_prefix("SHA256: "))
        .expect("second SHA256 line");
    assert_ne!(first_sha, second_sha);
}

#[test]
fn config_test_validates_http_request_rules_without_enabling_interception() {
    let work = tempfile::tempdir().unwrap();
    let cfg = work.path().join("config.yaml");
    let check = |yaml: &str, expected: Option<&str>| {
        std::fs::write(&cfg, yaml).unwrap();
        let out = Command::new(bin())
            .args(["-t", "-d"])
            .arg(work.path())
            .arg("-f")
            .arg(&cfg)
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.success(), expected.is_none(), "{text}");
        if let Some(expected) = expected {
            assert!(text.contains(expected), "{text}");
        }
    };
    check("http-engine:\n  request-rules: []\n", None);
    let rules = "http-engine:\n  request-rules:\n    - 'USER-AGENT,Player/*,DIRECT'\n";
    check(rules, Some("requires http-engine.enable or mitm.enable"));
    check(
        &format!("mitm:\n  enable: true\n  hostname: [route.test]\n{rules}"),
        None,
    );
    check(
        "http-engine:\n  enable: true\n  request-rules:\n    - 'URL-REGEX,/key/[a-z]{1,3}$,REJECT-DROP'\n",
        None,
    );
    for line in [
        "DOMAIN,route.test,DIRECT",
        "URL-REGEX,[,DIRECT",
        "USER-AGENT,,DIRECT",
        "USER-AGENT,app",
        "URL-REGEX,.*,missing",
        "URL-REGEX,.*,PASS",
    ] {
        check(
            &format!("http-engine:\n  enable: true\n  request-rules:\n    - '{line}'\n"),
            Some("http-engine.request-rules[0]"),
        );
    }
    assert!(
        !work
            .path()
            .join(mahoro_mitm::ca::DEFAULT_CA_CERT_FILENAME)
            .exists()
    );
}

#[test]
fn config_test_is_side_effect_free_and_rejects_invalid_ca() {
    let work = tempfile::tempdir().unwrap();
    let home = work.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let cfg = work.path().join("config.yaml");
    std::fs::write(
        &cfg,
        "mixed-port: 0\nmitm:\n  enable: true\n  hostname:\n    - \"*.example.com\"\n",
    )
    .unwrap();

    let out = Command::new(bin())
        .args(["-t", "-d"])
        .arg(&home)
        .arg("-f")
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_dir(&home).unwrap().count(),
        0,
        "mahoro -t must not create CA files in -d"
    );

    // Explicit invalid PEM fails -t cleanly.
    let bad_cert = work.path().join("bad.crt");
    let bad_key = work.path().join("bad.key");
    std::fs::write(&bad_cert, "not a pem").unwrap();
    std::fs::write(&bad_key, "not a key").unwrap();
    std::fs::write(
        &cfg,
        format!(
            "mixed-port: 0\nmitm:\n  enable: true\n  ca-cert: {}\n  ca-key: {}\n",
            bad_cert.display(),
            bad_key.display()
        ),
    )
    .unwrap();
    let bad = Command::new(bin())
        .args(["-t", "-d"])
        .arg(&home)
        .arg("-f")
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(!bad.status.success());
}

#[cfg(unix)]
#[test]
fn live_daemon_auto_generates_once_and_reloads_on_restart() {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let work = tempfile::tempdir().unwrap();
    let home = work.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let cfg = work.path().join("config.yaml");
    std::fs::write(&cfg, "mixed-port: 0\nmitm:\n  enable: true\n").unwrap();

    let cert_path = home.join("mitm-ca.crt");
    let key_path = home.join("mitm-ca.key");

    let run_once = |wait_for: &str| -> String {
        let mut child = Command::new(bin())
            .args(["-d"])
            .arg(&home)
            .arg("-f")
            .arg(&cfg)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mahoro");
        let mut stdout = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut buf = String::new();
            let mut chunk = [0u8; 4096];
            while let Ok(n) = stdout.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                buf.push_str(&String::from_utf8_lossy(&chunk[..n]));
                let _ = tx.send(buf.clone());
            }
            buf
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut seen = String::new();
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remaining.min(Duration::from_millis(100))) {
                Ok(text) => {
                    seen = text;
                    if seen.contains(wait_for) {
                        break;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        let final_out = reader.join().unwrap_or(seen);
        let mut stderr = String::new();
        if let Some(mut err) = child.stderr.take() {
            let _ = err.read_to_string(&mut stderr);
        }
        assert!(
            final_out.contains(wait_for),
            "expected {wait_for:?} in stdout:\n{final_out}\nstderr:\n{stderr}"
        );
        final_out
    };

    let first_log = run_once("MITM Root CA generated:");
    assert!(cert_path.is_file());
    assert!(key_path.is_file());
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let first_sha = first_log
        .split("sha256=")
        .nth(1)
        .and_then(|s| s.split(|c: char| !c.is_ascii_hexdigit()).next())
        .expect("sha256 in generated log")
        .to_owned();
    assert_eq!(first_sha.len(), 64);

    let second_log = run_once("MITM Root CA loaded:");
    assert!(
        second_log.contains(&format!("sha256={first_sha}")),
        "expected same sha256 on restart:\n{second_log}"
    );
}
