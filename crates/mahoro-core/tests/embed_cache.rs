#![cfg(feature = "embed")]

use std::net::IpAddr;
use std::sync::Arc;

use mahoro_core::cache::{
    CacheError, CacheStore, DEFAULT_CACHE_FILENAME, EtagWithHash, STORAGE_SIZE_LIMIT,
};
use mahoro_core::config::parse_and_validate_at;
use mahoro_core::stats::ConnectionManager;
use mahoro_core::tunnel::Tunnel;
use redb::{Database, ReadableDatabase, TableDefinition, TableError};

const PROFILE: &[u8] = br#"
profile: {store-selected: true}
proxy-groups:
  - {name: pick, type: select, proxies: [DIRECT, REJECT, REJECT-DROP]}
"#;

fn assert_pick(tunnel: &Tunnel, expected: &str) {
    assert_eq!(
        tunnel.get_proxy("pick").unwrap().now().as_deref(),
        Some(expected)
    );
}

#[tokio::test]
async fn disk_selections_stay_private_across_manual_changes_and_tunnel_reload() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let path = home.join(DEFAULT_CACHE_FILENAME);
    let config = parse_and_validate_at(PROFILE, home).unwrap();
    {
        let cache = CacheStore::open(&path).unwrap();
        cache.set_selected("pick", "REJECT").unwrap();
        cache.set_storage("key", b"old").unwrap();
    }
    {
        let cache = Arc::new(CacheStore::open_without_selections(&path).unwrap());
        assert_eq!(cache.path(), Some(path.as_path()));
        assert_eq!(cache.get_storage("key").unwrap().unwrap(), b"old");
        cache.set_storage("key", b"new").unwrap();
        cache.set_store_selected(false);
        cache.set_store_selected(true);
        assert!(!cache.store_selected());
        cache.set_selected("other", "DIRECT").unwrap();
        assert!(cache.selected_map().unwrap().is_empty());

        let old = Tunnel::from_validated_config_at(
            &config,
            Some(cache.clone()),
            ConnectionManager::new(),
            home,
        )
        .unwrap();
        assert_pick(&old, "DIRECT");
        old.select_proxy_manually("pick", "REJECT-DROP")
            .await
            .unwrap();
        assert_pick(&old, "REJECT-DROP");
        let next = Tunnel::reload_validated_config_at(
            &config,
            Some(cache.clone()),
            &old,
            &config.raw,
            home,
        )
        .unwrap();
        assert_pick(&next, "DIRECT");
        next.select_proxy("pick", "REJECT-DROP").unwrap();
        assert_pick(&next, "REJECT-DROP");
        assert!(cache.selected_map().unwrap().is_empty());
    }

    let cache = Arc::new(CacheStore::open(&path).unwrap());
    assert_eq!(cache.get_storage("key").unwrap().unwrap(), b"new");
    let saved = cache.selected_map().unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved["pick"], "REJECT");
    // 普通缓存仍按候选配置恢复选择，不受当前配置开关影响。
    cache.set_store_selected(false);
    let tunnel =
        Tunnel::from_validated_config_at(&config, Some(cache), ConnectionManager::new(), home)
            .unwrap();
    assert_pick(&tunnel, "REJECT");
}

#[test]
fn isolated_disk_cache_never_creates_the_selected_table() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(DEFAULT_CACHE_FILENAME);
    let cache = CacheStore::open_without_selections(&path).unwrap();
    cache.set_store_selected(true);
    cache.set_selected("pick", "REJECT").unwrap();
    drop(cache);

    let db = Database::open(&path).unwrap();
    let txn = db.begin_read().unwrap();
    assert!(matches!(
        txn.open_table(TableDefinition::<&str, &str>::new("selected")),
        Err(TableError::TableDoesNotExist(_))
    ));
}

#[test]
fn reopening_an_existing_schema_adds_only_missing_tables_and_rejects_wrong_types() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(DEFAULT_CACHE_FILENAME);
    {
        let cache = CacheStore::open_without_selections(&path).unwrap();
        cache.set_storage("previous", b"keep").unwrap();
    }
    {
        let cache = CacheStore::open(&path).unwrap();
        assert_eq!(cache.get_storage("previous").unwrap().unwrap(), b"keep");
        cache.set_selected("pick", "saved").unwrap();
    }
    {
        let db = Database::open(&path).unwrap();
        let write = db.begin_write().unwrap();
        write
            .delete_table(TableDefinition::<&str, &str>::new("selected"))
            .unwrap();
        write
            .open_table(TableDefinition::<&str, u64>::new("selected"))
            .unwrap();
        write.commit().unwrap();
    }
    assert!(CacheStore::open(&path).is_err());
    let cache = CacheStore::open_without_selections(&path).unwrap();
    assert_eq!(cache.get_storage("previous").unwrap().unwrap(), b"keep");
}

#[test]
fn isolated_disk_cache_does_not_replace_an_unreadable_database() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(DEFAULT_CACHE_FILENAME);
    let bytes = b"unrecognized cache format";
    std::fs::write(&path, bytes).unwrap();
    let err = CacheStore::open_without_selections(&path).unwrap_err();
    assert!(
        matches!(err, CacheError::Corrupt(_)),
        "unexpected error: {err}"
    );
    assert_eq!(std::fs::read(path).unwrap(), bytes);
}

#[tokio::test]
async fn memory_caches_isolate_leases_storage_and_provider_metadata_without_files() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let cache = Arc::new(CacheStore::in_memory().unwrap());
    assert!(cache.path().is_none());
    let config = parse_and_validate_at(PROFILE, home).unwrap();
    let tunnel = Tunnel::from_validated_config_at(
        &config,
        Some(cache.clone()),
        ConnectionManager::new(),
        home,
    )
    .unwrap();
    cache.set_store_selected(true);
    tunnel.select_proxy("pick", "REJECT").unwrap();
    assert_pick(&tunnel, "REJECT");
    assert!(!cache.store_selected());
    assert!(cache.selected_map().unwrap().is_empty());

    let other = CacheStore::in_memory().unwrap();
    for (leases, isolated, ip) in [
        (cache.fakeip_v4(), other.fakeip_v4(), "198.18.0.7"),
        (cache.fakeip_v6(), other.fakeip_v6(), "fc00::7"),
    ] {
        let ip = ip.parse::<IpAddr>().unwrap();
        leases.put_lease("lease.test", ip).unwrap();
        assert_eq!(leases.get_by_host("lease.test").unwrap(), Some(ip));
        assert_eq!(leases.get_by_ip(ip).unwrap().as_deref(), Some("lease.test"));
        assert_eq!(isolated.get_by_ip(ip).unwrap(), None);
    }
    cache.set_storage("key", b"value").unwrap();
    assert_eq!(cache.get_storage("key").unwrap().unwrap(), b"value");
    assert_eq!(other.get_storage("key").unwrap(), None);
    assert!(
        cache
            .set_storage("large", &vec![0; STORAGE_SIZE_LIMIT + 1])
            .is_err()
    );

    let etag = EtagWithHash {
        hash: [9; 32],
        etag: "v1".to_owned(),
        updated_unix_secs: 123,
    };
    let url = "https://example.test/resource";
    cache.set_etag_with_hash(url, &etag).unwrap();
    cache.set_subscription_info("source", "total=42").unwrap();
    assert_eq!(cache.get_etag_with_hash(url).unwrap(), Some(etag));
    assert_eq!(other.get_etag_with_hash(url).unwrap(), None);
    assert_eq!(
        cache.get_subscription_info("source").unwrap().as_deref(),
        Some("total=42")
    );
    assert_eq!(other.get_subscription_info("source").unwrap(), None);
    assert!(home.read_dir().unwrap().next().is_none());
}
