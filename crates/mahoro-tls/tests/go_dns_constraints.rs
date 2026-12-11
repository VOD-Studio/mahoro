use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rustls_shaped::RootCertStore;
use rustls_shaped::client::{
    verify_server_cert_signed_by_trust_anchor,
    verify_server_cert_signed_by_trust_anchor_with_go_dns_constraints,
};
use rustls_shaped::pki_types::{CertificateDer, UnixTime};
use rustls_shaped::server::ParsedCertificate;

const FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../rust/app-cases/fixtures/sudoku-go-dns-constraints.tsv"
));

#[test]
fn raw_dns_constraint_verification_matches_signed_go_vectors() {
    let provider = rustls_shaped::crypto::ring::default_provider();
    let algorithms = provider.signature_verification_algorithms.all;
    let now = UnixTime::since_unix_epoch(Duration::from_secs(1_800_000_000));
    let mut cases = 0;
    for line in FIXTURE.lines().filter(|line| !line.starts_with('#')) {
        let fields = line.split('\t').collect::<Vec<_>>();
        let [label, expected, root, intermediate, leaf] = fields.as_slice() else {
            panic!("invalid Go DNS constraint fixture line");
        };
        let root = certificate(root);
        let leaf = certificate(leaf);
        let intermediates = if intermediate.is_empty() {
            Vec::new()
        } else {
            vec![certificate(intermediate)]
        };
        let mut roots = RootCertStore::empty();
        roots.add(root.clone()).unwrap();
        let parsed = ParsedCertificate::try_from(&leaf).unwrap();
        let compat = verify_server_cert_signed_by_trust_anchor_with_go_dns_constraints(
            &parsed,
            &roots,
            &intermediates,
            now,
            algorithms,
        );
        assert_eq!(compat.is_ok(), *expected == "true", "{label}: {compat:?}");

        if *label == "permitted-subdomain" {
            assert!(
                verify_server_cert_signed_by_trust_anchor(
                    &parsed,
                    &roots,
                    &intermediates,
                    now,
                    algorithms,
                )
                .is_err(),
                "default shaped verification must retain its strict DNS grammar"
            );
            let mut roots = rustls::RootCertStore::empty();
            roots.add(root).unwrap();
            let parsed = rustls::server::ParsedCertificate::try_from(&leaf).unwrap();
            assert!(
                rustls::client::verify_server_cert_signed_by_trust_anchor(
                    &parsed,
                    &roots,
                    &intermediates,
                    now,
                    algorithms,
                )
                .is_err(),
                "ordinary Rustls must retain its strict DNS grammar"
            );
        }
        cases += 1;
    }
    assert_ne!(cases, 0);
}

fn certificate(encoded: &str) -> CertificateDer<'static> {
    CertificateDer::from(STANDARD.decode(encoded).unwrap())
}
