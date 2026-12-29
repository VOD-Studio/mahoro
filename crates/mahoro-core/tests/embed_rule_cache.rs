#![cfg(feature = "embed")]

use std::fs;
use std::path::Path;
use std::sync::Arc;

use mahoro_core::cache::CacheStore;
use mahoro_core::config::parse_and_validate_at;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use mahoro_rules::geodata::router::DomainMatcher;
use redb::{Database, ReadableTable, TableDefinition};

const PROFILE: &[u8] = br#"
rule-providers:
  domains: {type: http, url: 'https://example.invalid/d', path: domains, behavior: domain, format: yaml, interval: 0}
  networks: {type: file, path: networks, behavior: ipcidr, format: text}
  classical: {type: file, path: classical, behavior: classical, format: text}
rules: ['RULE-SET,domains,REJECT','RULE-SET,networks,REJECT','MATCH,DIRECT']
"#;

async fn start(home: &Path) -> Arc<Tunnel> {
    let cache = CacheStore::open_without_selections(home.join("data.redb")).unwrap();
    let config = parse_and_validate_at(PROFILE, home).unwrap();
    let tunnel = Tunnel::from_validated_config_at(
        &config,
        Some(Arc::new(cache)),
        ConnectionManager::new(),
        home,
    )
    .unwrap();
    tunnel.initialize_providers().await;
    tunnel
}

fn setup(home: &Path) {
    fs::write(
        home.join("domains"),
        format!(
            "payload:\n{}",
            "  - '+.one.example'\n  - '*.two.example'\n".repeat(100)
        ),
    )
    .unwrap();
    fs::write(
        home.join("networks"),
        "192.0.2.0/25\n192.0.2.128/25\n2001:db8::/32\n".repeat(100),
    )
    .unwrap();
    fs::write(home.join("classical"), "DOMAIN,three.example\n".repeat(200)).unwrap();
}

fn assert_matches(tunnel: &Tunnel) {
    let providers = tunnel.rule_providers();
    let domains = &providers["domains"];
    assert_eq!(domains.info().rule_count, 200);
    assert!(domains.apply_domain("one.example"));
    assert!(domains.apply_domain("sub.ONE.example"));
    assert!(domains.apply_domain("a.two.example"));
    assert!(!domains.apply_domain("two.example"));
    assert!(!domains.apply_domain("a.b.two.example"));
    let networks = &providers["networks"];
    assert_eq!(networks.info().rule_count, 300);
    let ranges = networks.ip_cidr_set().unwrap();
    assert_eq!(ranges.len(), 2);
    assert!(ranges.is_contain_str("192.0.2.255"));
    assert!(!ranges.is_contain_str("192.0.3.0"));
    assert!(ranges.is_contain_str("2001:db8::1"));
    assert!(!ranges.is_contain_str("2001:db9::1"));
    assert!(providers["classical"].apply_domain("three.example"));
}

#[tokio::test]
async fn restart_uses_published_matchers_but_not_stale_files_or_classical_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    setup(home);
    for hits in [0, 2] {
        let tunnel = start(home).await;
        assert_eq!(tunnel.cache().unwrap().rule_cache_hits(), hits);
        assert_matches(&tunnel);
        tunnel.shutdown_providers().await;
    }
    let path = home.join("domains");
    let bytes = fs::read_to_string(&path).unwrap();
    fs::write(&path, bytes.replace("one", "ten")).unwrap();
    {
        let tunnel = start(home).await;
        assert_eq!(tunnel.cache().unwrap().rule_cache_hits(), 1);
        let domains = &tunnel.rule_providers()["domains"];
        assert!(domains.apply_domain("ten.example"));
        assert!(!domains.apply_domain("one.example"));
        assert!(
            domains
                .replace_from_bytes(bytes.replace("one", "six").into_bytes())
                .await
                .unwrap()
        );
        assert!(
            domains
                .replace_from_bytes(b"payload: []".to_vec())
                .await
                .is_err()
        );
        assert!(domains.apply_domain("six.example"));
        tunnel.shutdown_providers().await;
    }
    fs::remove_file(home.join("networks")).unwrap();
    let tunnel = start(home).await;
    assert_eq!(tunnel.cache().unwrap().rule_cache_hits(), 1);
    let domains = &tunnel.rule_providers()["domains"];
    assert!(domains.apply_domain("six.example"));
    assert!(!domains.apply_domain("ten.example"));
    assert!(
        tunnel.rule_providers()["networks"]
            .ip_cidr_set()
            .unwrap()
            .is_empty()
    );
    tunnel.shutdown_providers().await;
}

#[tokio::test]
async fn corrupted_blobs_are_rebuilt_without_changing_sources_or_other_tables() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path();
    setup(home);
    let domain_file = fs::read(home.join("domains")).unwrap();
    {
        let tunnel = start(home).await;
        tunnel.cache().unwrap().set_storage("keep", b"old").unwrap();
        tunnel.shutdown_providers().await;
    }
    {
        let db = Database::open(home.join("data.redb")).unwrap();
        let write = db.begin_write().unwrap();
        {
            let mut table = write
                .open_table(TableDefinition::<&[u8; 32], &[u8]>::new("rule_matchers"))
                .unwrap();
            let keys: Vec<_> = table
                .iter()
                .unwrap()
                .map(|item| *item.unwrap().0.value())
                .collect();
            assert_eq!(keys.len(), 2);
            let mut data = table.get(&keys[0]).unwrap().unwrap().value().to_vec();
            *data.last_mut().unwrap() ^= 1;
            table.insert(&keys[0], data.as_slice()).unwrap();
            table.insert(&keys[1], &data[..8]).unwrap();
        }
        write.commit().unwrap();
    }
    for hits in [0, 2] {
        let tunnel = start(home).await;
        let cache = tunnel.cache().unwrap();
        assert_eq!(cache.rule_cache_hits(), hits);
        assert_eq!(
            cache.get_storage("keep").unwrap().as_deref(),
            Some(b"old".as_slice())
        );
        assert_matches(&tunnel);
        tunnel.shutdown_providers().await;
    }
    assert_eq!(fs::read(home.join("domains")).unwrap(), domain_file);
}
