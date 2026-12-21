use mahoro_tls::ca::{CaError, parse_pem_keypair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

const CERT: &[u8] = b"-----BEGIN CERTIFICATE-----\nAQ==\n-----END CERTIFICATE-----\n";

#[test]
fn mixed_bundle_preserves_chain_order_and_first_key() {
    let bundle = [
        CERT,
        b"-----BEGIN EC PRIVATE KEY-----\nAg==\n-----END EC PRIVATE KEY-----\n",
        b"-----BEGIN CERTIFICATE-----\nAw==\n-----END CERTIFICATE-----\n",
        b"-----BEGIN PRIVATE KEY-----\nBA==\n-----END PRIVATE KEY-----\n",
    ]
    .concat();
    let (chain, key) = parse_pem_keypair(&bundle, &bundle).unwrap();
    assert_eq!(
        chain,
        [CertificateDer::from(vec![1]), CertificateDer::from(vec![3])]
    );
    assert!(matches!(key, PrivateKeyDer::Sec1(_)));
    assert_eq!(key.secret_der(), &[2]);
}

#[test]
fn missing_and_malformed_pem_are_distinct() {
    for (cert, key, expected) in [
        (CERT, CERT, "no private key found in PEM"),
        (
            CERT,
            b"-----BEGIN PRIVATE KEY-----\n",
            "parse private key: section end \"PRIVATE KEY\" missing",
        ),
        (
            b"-----BEGIN CERTIFICATE----\n",
            CERT,
            "parse cert chain: illegal section start: \"-----BEGIN CERTIFICATE----\\n\"",
        ),
    ] {
        let error = parse_pem_keypair(cert, key).unwrap_err();
        assert!(matches!(error, CaError::InvalidCertificate(message) if message == expected));
    }
}
