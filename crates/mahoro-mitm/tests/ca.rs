use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use mahoro_mitm::ca::{P12Source, PemSource, RootCa, RootCaStore};
use mahoro_tls::ca::calculate_fingerprint;
use rcgen::{CertificateParams, KeyPair};
use x509_parser::prelude::{BasicConstraints, ParsedExtension, X509Version};

#[test]
fn generated_root_ca_satisfies_x509_constraints_and_uniqueness() {
    let first = RootCa::generate().expect("generate first Root CA");
    let second = RootCa::generate().expect("generate second Root CA");

    assert_ne!(first.common_name(), second.common_name());
    assert_ne!(first.fingerprint_sha256(), second.fingerprint_sha256());
    assert!(
        first.common_name().starts_with("Mahoro MITM Root CA"),
        "unexpected CN: {}",
        first.common_name()
    );
    assert_eq!(first.fingerprint_sha256().len(), 64);
    assert_eq!(
        first.fingerprint_sha256(),
        calculate_fingerprint(first.cert_der())
    );

    let (rem, cert) = x509_parser::parse_x509_certificate(first.cert_der()).expect("parse DER");
    assert!(rem.is_empty());
    assert_eq!(cert.version(), X509Version::V3);

    let (_, cert2) = x509_parser::parse_x509_certificate(second.cert_der()).expect("parse DER 2");
    assert_ne!(cert.raw_serial(), cert2.raw_serial());

    // ECDSA P-256 signature algorithm (ecdsa-with-SHA256 = 1.2.840.10045.4.3.2)
    assert_eq!(
        cert.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.10045.4.3.2"
    );

    // BasicConstraints(CA:TRUE, pathlen:0)
    let bc = cert
        .basic_constraints()
        .expect("basic constraints extension result")
        .expect("basic constraints present");
    assert!(bc.critical, "BasicConstraints must be critical");
    assert_eq!(
        bc.value,
        &BasicConstraints {
            ca: true,
            path_len_constraint: Some(0),
        }
    );

    // KeyUsage(keyCertSign, cRLSign)
    let ku = cert
        .key_usage()
        .expect("key usage extension result")
        .expect("key usage present");
    assert!(ku.critical, "KeyUsage must be critical");
    assert!(ku.value.key_cert_sign());
    assert!(ku.value.crl_sign());
    assert!(!ku.value.digital_signature());

    // Subject Key Identifier present and non-empty
    let ski = cert
        .extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0),
            _ => None,
        })
        .expect("SKI extension present");
    assert!(!ski.is_empty());

    // Validity: backdated before now and ~10 years after now
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    assert!(not_before <= now, "not_before should be backdated");
    let validity_days = (not_after - not_before) / 86_400;
    assert!(
        (3649..=3655).contains(&validity_days),
        "expected ~10-year validity, got {validity_days} days"
    );
}

#[test]
fn debug_redacts_private_key() {
    let ca = RootCa::generate().expect("generate Root CA");
    let rendered = format!("{ca:?}");
    assert!(rendered.contains("[REDACTED]"), "{rendered}");
    assert!(!rendered.contains("BEGIN PRIVATE KEY"), "{rendered}");
    assert!(!rendered.contains(ca.key_pem()), "{rendered}");
}

#[test]
fn from_pem_round_trips_and_signs_leaf_certificate() {
    let original = RootCa::generate().expect("generate Root CA");
    let loaded = RootCa::from_pem(original.cert_pem(), original.key_pem()).expect("reload PEM");
    assert_eq!(loaded.fingerprint_sha256(), original.fingerprint_sha256());
    assert_eq!(loaded.common_name(), original.common_name());

    let issuer = loaded.to_rcgen_issuer().expect("build rcgen issuer");
    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let leaf_params = CertificateParams::new(vec!["example.com".to_owned()]).expect("leaf params");
    let leaf = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf");

    let (_, parsed_ca) = x509_parser::parse_x509_certificate(loaded.cert_der()).unwrap();
    let (_, parsed_leaf) = x509_parser::parse_x509_certificate(leaf.der()).unwrap();
    parsed_leaf
        .verify_signature(Some(parsed_ca.public_key()))
        .expect("leaf signature verifies against Root CA");
}

#[test]
fn from_pem_rejects_malformed_mismatched_and_non_ca_inputs() {
    let ca1 = RootCa::generate().expect("ca1");
    let ca2 = RootCa::generate().expect("ca2");

    assert!(RootCa::from_pem("not a cert", ca1.key_pem()).is_err());
    assert!(RootCa::from_pem(ca1.cert_pem(), "not a key").is_err());
    assert!(RootCa::from_pem(ca1.cert_pem(), ca2.key_pem()).is_err());

    let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf_params = CertificateParams::new(vec!["leaf.test".to_owned()]).unwrap();
    let leaf_cert = leaf_params.self_signed(&leaf_key).unwrap();
    assert!(RootCa::from_pem(&leaf_cert.pem(), &leaf_key.serialize_pem()).is_err());
}

#[test]
fn write_to_files_enforces_unix_0600_and_overwrite_flag() {
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("mitm-ca.crt");
    let key_path = dir.path().join("mitm-ca.key");

    let ca1 = RootCa::generate().unwrap();
    ca1.write_to_files(&cert_path, &key_path, false).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "private key must be 0600, got {mode:o}");
    }

    let ca2 = RootCa::generate().unwrap();
    assert!(ca2.write_to_files(&cert_path, &key_path, false).is_err());
    ca2.write_to_files(&cert_path, &key_path, true).unwrap();

    let reloaded = RootCa::from_sources(
        &PemSource::File(cert_path),
        &PemSource::File(key_path.clone()),
    )
    .unwrap();
    assert_eq!(reloaded.fingerprint_sha256(), ca2.fingerprint_sha256());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[test]
fn load_or_generate_creates_once_reloads_thereafter_and_rejects_half_pair() {
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("mitm-ca.crt");
    let key_path = dir.path().join("mitm-ca.key");

    let (first, generated) = RootCa::load_or_generate(&cert_path, &key_path).unwrap();
    assert!(generated);

    let (second, generated) = RootCa::load_or_generate(&cert_path, &key_path).unwrap();
    assert!(!generated);
    assert_eq!(first.fingerprint_sha256(), second.fingerprint_sha256());

    std::fs::remove_file(&key_path).unwrap();
    assert!(RootCa::load_or_generate(&cert_path, &key_path).is_err());
}

#[test]
fn pem_source_classifies_inline_and_resolves_paths() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let inline = "  -----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n";
    assert_eq!(
        PemSource::from_config(home, inline).unwrap(),
        PemSource::Inline(inline.to_owned())
    );
    assert_eq!(
        PemSource::from_config(home, "certs/ca.crt").unwrap(),
        PemSource::File(home.join("certs/ca.crt"))
    );
}

#[test]
fn store_tracks_generation_and_notifies_only_on_change() {
    let ca1 = Arc::new(RootCa::generate().unwrap());
    let ca1_clone = Arc::new(RootCa::from_pem(ca1.cert_pem(), ca1.key_pem()).unwrap());
    let ca2 = Arc::new(RootCa::generate().unwrap());

    let store = RootCaStore::new(ca1.clone());
    let mut rx = store.subscribe();
    assert_eq!(store.generation(), 1);

    assert!(store.replace(ca1_clone).is_none());
    assert_eq!(store.generation(), 1);
    assert!(!rx.has_changed().unwrap());

    let snap = store.replace(ca2.clone()).expect("changed");
    assert_eq!(snap.generation, 2);
    assert_eq!(snap.ca.fingerprint_sha256(), ca2.fingerprint_sha256());
    assert!(rx.has_changed().unwrap());
    assert_eq!(rx.borrow_and_update().generation, 2);
}

#[test]
fn p12_root_ca_loads_from_file_and_inline_base64_and_rejects_bad_passphrase() {
    let dir = tempfile::tempdir().unwrap();
    let ca = RootCa::generate().unwrap();
    let p12_bytes = ca.export_p12("s3cr3t-p12").unwrap();
    let p12_path = dir.path().join("ca.p12");
    std::fs::write(&p12_path, &p12_bytes).unwrap();

    // 1. File-backed .p12 loads cleanly with matching fingerprint.
    let file_src = P12Source::from_config(dir.path(), "ca.p12").unwrap();
    assert!(matches!(file_src, P12Source::File(_)));
    let loaded_file = RootCa::from_p12_source(&file_src, "s3cr3t-p12").unwrap();
    assert_eq!(loaded_file.fingerprint_sha256(), ca.fingerprint_sha256());

    // 2. Inline base64 (both raw and base64:-prefixed) loads cleanly.
    let b64 = BASE64_STANDARD.encode(&p12_bytes);
    let inline_src = P12Source::from_config(dir.path(), &b64).unwrap();
    assert!(matches!(inline_src, P12Source::Inline(_)));
    let loaded_inline = RootCa::from_p12_source(&inline_src, "s3cr3t-p12").unwrap();
    assert_eq!(loaded_inline.fingerprint_sha256(), ca.fingerprint_sha256());

    let prefixed = format!("base64:{b64}");
    let prefixed_src = P12Source::from_config(dir.path(), &prefixed).unwrap();
    let loaded_prefixed = RootCa::from_p12_source(&prefixed_src, "s3cr3t-p12").unwrap();
    assert_eq!(
        loaded_prefixed.fingerprint_sha256(),
        ca.fingerprint_sha256()
    );

    // 3. Wrong passphrase is rejected cleanly.
    let err = RootCa::from_p12(&p12_bytes, "wrong-pass").unwrap_err();
    assert!(err.to_string().contains("PKCS#12"), "unexpected err: {err}");
}
