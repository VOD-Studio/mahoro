use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::sync::Arc;

use mahoro_mitm::ca::{RootCa, RootCaStore};
use mahoro_mitm::cert::{CertIdentity, CertIssuer, LazyCertIssuer};
use tokio::sync::Barrier;
use x509_parser::prelude::{BasicConstraints, GeneralName, ParsedExtension, X509Version};

#[tokio::test]
async fn minted_dns_leaf_satisfies_apple_and_chrome_x509_constraints() {
    let ca = Arc::new(RootCa::generate().expect("generate Root CA"));
    let store = Arc::new(RootCaStore::new(Arc::clone(&ca)));
    let issuer: Arc<dyn CertIssuer> = Arc::new(LazyCertIssuer::new(store));

    let id = CertIdentity::dns("API.Example.COM.");
    assert_eq!(id, CertIdentity::Dns("api.example.com".to_owned()));

    let first = issuer.issue(&id).await.expect("issue first leaf");
    assert_eq!(first.cert.len(), 1);
    assert_eq!(issuer.cache_len(), 1);

    let (rem, leaf) = x509_parser::parse_x509_certificate(&first.cert[0]).expect("parse leaf DER");
    assert!(rem.is_empty());
    assert_eq!(leaf.version(), X509Version::V3);

    // Signature verifies against Root CA
    let (_, parsed_ca) = x509_parser::parse_x509_certificate(ca.cert_der()).expect("parse CA DER");
    leaf.verify_signature(Some(parsed_ca.public_key()))
        .expect("leaf signature verifies against Root CA");

    // ECDSA P-256 signature algorithm (ecdsa-with-SHA256 = 1.2.840.10045.4.3.2)
    assert_eq!(
        leaf.signature_algorithm.algorithm.to_id_string(),
        "1.2.840.10045.4.3.2"
    );
    // ECDSA P-256 public key (id-ecPublicKey = 1.2.840.10045.2.1, prime256v1 = 1.2.840.10045.3.1.7)
    assert_eq!(
        leaf.public_key().algorithm.algorithm.to_id_string(),
        "1.2.840.10045.2.1"
    );
    assert_eq!(
        leaf.public_key()
            .algorithm
            .parameters
            .as_ref()
            .and_then(|any| any.as_oid().ok())
            .map(|oid| oid.to_id_string()),
        Some("1.2.840.10045.3.1.7".to_owned())
    );

    // BasicConstraints(CA:FALSE) explicitly present
    let bc = leaf
        .basic_constraints()
        .expect("basic constraints result")
        .expect("basic constraints extension present");
    assert_eq!(
        bc.value,
        &BasicConstraints {
            ca: false,
            path_len_constraint: None,
        }
    );

    // KeyUsage(digitalSignature)
    let ku = leaf
        .key_usage()
        .expect("key usage result")
        .expect("key usage extension present");
    assert!(ku.value.digital_signature());
    assert!(!ku.value.key_cert_sign());

    // ExtendedKeyUsage(serverAuth)
    let eku = leaf
        .extended_key_usage()
        .expect("eku result")
        .expect("eku extension present");
    assert!(eku.value.server_auth);
    assert!(!eku.value.client_auth);

    // SubjectKeyIdentifier and AuthorityKeyIdentifier matching Root CA's SKI
    let leaf_ski = leaf
        .extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0),
            _ => None,
        })
        .expect("leaf SKI present");
    assert!(!leaf_ski.is_empty());

    let ca_ski = parsed_ca
        .extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0),
            _ => None,
        })
        .expect("CA SKI present");
    let leaf_aki = leaf
        .extensions()
        .iter()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::AuthorityKeyIdentifier(aki) => {
                aki.key_identifier.as_ref().map(|k| k.0)
            }
            _ => None,
        })
        .expect("leaf AKI present");
    assert_eq!(leaf_aki, ca_ski);

    // Validity: not_before backdated ~24h, not_after ~90 days from now
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let not_before = leaf.validity().not_before.timestamp();
    let not_after = leaf.validity().not_after.timestamp();
    let backdate_secs = now - not_before;
    assert!(
        (23 * 3600..=25 * 3600).contains(&backdate_secs),
        "expected ~24h backdate, got {backdate_secs}s"
    );
    let forward_days = (not_after - now) / 86_400;
    assert!(
        (89..=91).contains(&forward_days),
        "expected ~90d forward validity, got {forward_days}d"
    );

    // DNS SAN and CN
    let san = leaf
        .subject_alternative_name()
        .expect("san result")
        .expect("san extension present");
    assert!(
        san.value
            .general_names
            .iter()
            .any(|name| matches!(name, GeneralName::DNSName("api.example.com")))
    );
    let cn = leaf
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok());
    assert_eq!(cn, Some("api.example.com"));

    // Distinct serial across different issued certificates
    let second = issuer
        .issue(&CertIdentity::dns("other.example.com"))
        .await
        .expect("issue second leaf");
    let (_, leaf2) = x509_parser::parse_x509_certificate(&second.cert[0]).unwrap();
    assert_ne!(leaf.raw_serial(), leaf2.raw_serial());
    assert_eq!(issuer.cache_len(), 2);
}

#[tokio::test]
async fn minted_ip_leaf_contains_ip_san_and_canonicalizes_v4_mapped() {
    let ca = Arc::new(RootCa::generate().unwrap());
    let store = Arc::new(RootCaStore::new(ca));
    let issuer = LazyCertIssuer::new(store);

    let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
    let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped());
    assert_eq!(CertIdentity::ip(v4), CertIdentity::ip(mapped));

    let v4_key = issuer
        .issue(&CertIdentity::ip(mapped))
        .await
        .expect("issue IPv4 leaf");
    let (_, v4_cert) = x509_parser::parse_x509_certificate(&v4_key.cert[0]).unwrap();
    let v4_san = v4_cert
        .subject_alternative_name()
        .unwrap()
        .expect("SAN present");
    assert!(
        v4_san
            .value
            .general_names
            .iter()
            .any(|name| matches!(name, GeneralName::IPAddress(bytes) if *bytes == [192, 0, 2, 10]))
    );

    let v6 = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let v6_key = issuer
        .issue(&CertIdentity::ip(v6))
        .await
        .expect("issue IPv6 leaf");
    let (_, v6_cert) = x509_parser::parse_x509_certificate(&v6_key.cert[0]).unwrap();
    let v6_san = v6_cert
        .subject_alternative_name()
        .unwrap()
        .expect("SAN present");
    assert!(
        v6_san
            .value
            .general_names
            .iter()
            .any(|name| matches!(name, GeneralName::IPAddress(bytes) if *bytes == Ipv6Addr::LOCALHOST.octets()))
    );
}

#[tokio::test]
async fn long_dns_name_omits_common_name_and_keeps_san() {
    let ca = Arc::new(RootCa::generate().unwrap());
    let store = Arc::new(RootCaStore::new(ca));
    let issuer = LazyCertIssuer::new(store);

    let host = format!("{}.example.com", "a".repeat(60));
    assert!(host.len() > 64);
    let key = issuer
        .issue(&CertIdentity::dns(&host))
        .await
        .expect("issue long DNS leaf");
    let (_, cert) = x509_parser::parse_x509_certificate(&key.cert[0]).unwrap();
    assert!(cert.subject().iter_common_name().next().is_none());
    let san = cert.subject_alternative_name().unwrap().unwrap();
    assert!(
        san.value
            .general_names
            .iter()
            .any(|name| matches!(name, GeneralName::DNSName(d) if *d == host))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_requests_for_same_sni_mint_once_via_singleflight() {
    let ca = Arc::new(RootCa::generate().unwrap());
    let store = Arc::new(RootCaStore::new(ca));
    let issuer = Arc::new(LazyCertIssuer::new(store));

    let concurrency = 16;
    let barrier = Arc::new(Barrier::new(concurrency));
    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let issuer = Arc::clone(&issuer);
        let barrier = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            issuer
                .issue(&CertIdentity::dns("concurrent.example.com"))
                .await
                .expect("issue concurrent leaf")
        }));
    }

    let mut results = Vec::with_capacity(concurrency);
    for handle in handles {
        results.push(handle.await.unwrap());
    }

    for key in &results[1..] {
        assert!(Arc::ptr_eq(&results[0], key));
    }
    assert_eq!(issuer.mint_count(), 1);
    assert_eq!(issuer.cache_len(), 1);
}

#[tokio::test]
async fn lru_evicts_least_recently_used_entry_at_capacity() {
    let ca = Arc::new(RootCa::generate().unwrap());
    let store = Arc::new(RootCaStore::new(ca));
    let issuer = LazyCertIssuer::with_capacity(store, NonZeroUsize::new(2).unwrap());

    let a = CertIdentity::dns("a.example");
    let b = CertIdentity::dns("b.example");
    let c = CertIdentity::dns("c.example");

    let key_a1 = issuer.issue(&a).await.unwrap();
    let _key_b1 = issuer.issue(&b).await.unwrap();
    // Touch `a` so `b` becomes least recently used.
    let key_a2 = issuer.issue(&a).await.unwrap();
    assert!(Arc::ptr_eq(&key_a1, &key_a2));

    let _key_c1 = issuer.issue(&c).await.unwrap();
    assert_eq!(issuer.cache_len(), 2);
    assert_eq!(issuer.mint_count(), 3);

    // `a` is still cached.
    let key_a3 = issuer.issue(&a).await.unwrap();
    assert!(Arc::ptr_eq(&key_a1, &key_a3));
    assert_eq!(issuer.mint_count(), 3);

    // `b` was evicted and must be re-minted.
    let _key_b2 = issuer.issue(&b).await.unwrap();
    assert_eq!(issuer.mint_count(), 4);
}

#[tokio::test]
async fn root_ca_rotation_flushes_cache_and_mints_under_new_ca() {
    let ca1 = Arc::new(RootCa::generate().unwrap());
    let ca2 = Arc::new(RootCa::generate().unwrap());
    let store = Arc::new(RootCaStore::new(Arc::clone(&ca1)));
    let issuer = LazyCertIssuer::new(Arc::clone(&store));

    let id = CertIdentity::dns("rotate.example");
    let key1 = issuer.issue(&id).await.unwrap();
    assert_eq!(issuer.cache_len(), 1);
    assert_eq!(issuer.mint_count(), 1);

    let (_, parsed_ca1) = x509_parser::parse_x509_certificate(ca1.cert_der()).unwrap();
    let (_, parsed_ca2) = x509_parser::parse_x509_certificate(ca2.cert_der()).unwrap();
    let (_, leaf1) = x509_parser::parse_x509_certificate(&key1.cert[0]).unwrap();
    assert!(
        leaf1
            .verify_signature(Some(parsed_ca1.public_key()))
            .is_ok()
    );

    store.replace(Arc::clone(&ca2)).expect("CA rotated");
    assert_eq!(issuer.cache_len(), 0);

    let key2 = issuer.issue(&id).await.unwrap();
    assert!(!Arc::ptr_eq(&key1, &key2));
    assert_eq!(issuer.cache_len(), 1);
    assert_eq!(issuer.mint_count(), 2);

    let (_, leaf2) = x509_parser::parse_x509_certificate(&key2.cert[0]).unwrap();
    assert!(
        leaf2
            .verify_signature(Some(parsed_ca2.public_key()))
            .is_ok()
    );
    assert!(
        leaf2
            .verify_signature(Some(parsed_ca1.public_key()))
            .is_err()
    );
}

#[test]
fn identity_prefers_sni_then_dst_ip_then_none() {
    let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(
        CertIdentity::from_host_or_ip(Some("Example.COM"), Some(ip)),
        Some(CertIdentity::Dns("example.com".to_owned()))
    );
    assert_eq!(
        CertIdentity::from_host_or_ip(Some(""), Some(ip)),
        Some(CertIdentity::Ip(ip))
    );
    assert_eq!(
        CertIdentity::from_host_or_ip(None, Some(ip)),
        Some(CertIdentity::Ip(ip))
    );
    assert_eq!(
        CertIdentity::from_host_or_ip(Some("10.0.0.2"), Some(ip)),
        Some(CertIdentity::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))))
    );
    assert_eq!(CertIdentity::from_host_or_ip(None, None), None);
}
