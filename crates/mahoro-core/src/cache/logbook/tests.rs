use super::*;

fn enabled() -> Settings {
    Settings {
        enable: true,
        ..Settings::default()
    }
}

fn store(dir: &tempfile::TempDir) -> Arc<CacheStore> {
    Arc::new(CacheStore::open(dir.path().join("cache.redb")).unwrap())
}

fn kinds(page: &Page) -> Vec<Kind> {
    page.events.iter().rev().map(|event| event.kind).collect()
}

#[test]
fn disabled_launch_and_invalid_retention_never_prepare_logbook_tables() {
    let dir = tempfile::tempdir().unwrap();
    let cache = store(&dir);
    let settings: Settings = serde_json::from_str("{}").unwrap();
    let book = Logbook::start(cache.clone(), &settings);
    book.record(Kind::GroupSwitch);
    book.stop();
    let read = cache.db.begin_read().unwrap();
    assert!(matches!(
        read.open_table(EVENTS),
        Err(redb::TableError::TableDoesNotExist(_))
    ));
    assert!(matches!(
        read.open_table(META),
        Err(redb::TableError::TableDoesNotExist(_))
    ));
    for raw in [
        r#"{"max-age-secs":0}"#,
        r#"{"max-bytes":65}"#,
        r#"{"max-bytes":16777217}"#,
    ] {
        assert!(
            serde_json::from_str::<Settings>(raw)
                .unwrap()
                .validate()
                .is_err()
        );
    }
    assert!(serde_json::from_str::<Settings>(r#"{"store-urls":true}"#).is_err());
}

#[tokio::test]
async fn crash_replay_clear_reload_and_clean_stop_keep_distinct_markers() {
    use Kind::*;
    let dir = tempfile::tempdir().unwrap();
    let settings = enabled();
    let first = Logbook::start(store(&dir), &settings);
    first.record(ReloadFailed);
    first.reload(&settings);
    let page = first.page(None, None, 10).await.unwrap();
    assert_eq!(kinds(&page), [Start, ReloadFailed, Reloaded]);
    let high_water = page.events[0].id;
    first.clear().await.unwrap();
    first.record(ScriptFailed);
    // Disconnect without Close, as on an abnormal exit. Join before reopening the
    // actual file so redb releases its lock, without touching the session marker.
    let worker = first.worker.write().unwrap().take().unwrap();
    drop(worker.tx);
    worker.join.unwrap().join().unwrap();
    let second = Logbook::start(store(&dir), &settings);
    let page = second.page(None, None, 10).await.unwrap();
    assert_eq!(kinds(&page), [ScriptFailed, UncleanStop, Start]);
    assert!(page.events.iter().all(|e| e.id > high_water));
    second.stop();
    second.stop();
    let third = Logbook::start(store(&dir), &settings);
    third.reload(&Settings::default());
    third.record(ScriptFailed);
    let fourth = Logbook::start_on_reload(store(&dir), &settings);
    let page = fourth.page(None, None, 10).await.unwrap();
    assert_eq!(
        kinds(&page),
        [
            ScriptFailed,
            UncleanStop,
            Start,
            CleanStop,
            Start,
            Disabled,
            Enabled
        ]
    );
    fourth.stop();
}

#[test]
fn interleaved_failures_coalesce_but_recovery_and_window_end_split_incidents() {
    use Kind::*;
    let dir = tempfile::tempdir().unwrap();
    let cache = store(&dir);
    let mut writer = Writer::new(cache, enabled(), Arc::default(), Start);
    writer.opening = Some((Start, 0));
    writer
        .flush(
            &[(DnsOutage, 20), (ProxyProviderOutage, 30)],
            false,
            false,
            35,
        )
        .unwrap();
    writer
        .flush(
            &[
                (DnsOutage, 40),
                (DnsRecovered, 45),
                (DnsOutage, 50),
                (ProxyProviderRecovered, 60),
                (DnsOutage, 60_050),
            ],
            false,
            false,
            60_050,
        )
        .unwrap();
    let page = writer.read(None, None, 10, 60_050).unwrap();
    assert_eq!(
        kinds(&page),
        [
            Start,
            DnsOutage,
            ProxyProviderOutage,
            DnsRecovered,
            DnsOutage,
            ProxyProviderRecovered,
            DnsOutage
        ]
    );
    let dns = writer.read(Some(DnsOutage), None, 3, 60_050).unwrap();
    assert_eq!(
        dns.events
            .iter()
            .map(|e| (e.first_ms, e.last_ms, e.count))
            .collect::<Vec<_>>(),
        [(60_050, 60_050, 1), (50, 50, 1), (20, 40, 2)]
    );
}

#[test]
fn age_and_byte_eviction_are_exact_and_do_not_evict_other_tables() {
    use Kind::*;
    let dir = tempfile::tempdir().unwrap();
    let cache = store(&dir);
    cache.set_storage("unrelated", b"keep").unwrap();
    let mut writer = Writer::new(
        cache.clone(),
        Settings {
            enable: true,
            max_age_secs: 1,
            max_bytes: ROW_BYTES * 3 - 1,
        },
        Arc::default(),
        Start,
    );
    writer.opening = Some((Start, 1));
    writer
        .flush(
            &[(GroupSwitch, 100), (TunNetworkChanged, 200)],
            false,
            false,
            200,
        )
        .unwrap();
    let rows = cache.db.begin_read().unwrap().open_table(EVENTS).unwrap();
    assert_eq!(rows.stats().unwrap().stored_bytes(), ROW_BYTES * 2);
    assert_eq!(
        kinds(&writer.read(None, None, 3, 1099).unwrap()),
        [GroupSwitch, TunNetworkChanged]
    );
    assert_eq!(writer.expires, 1100);
    writer.flush(&[], false, false, 1100).unwrap();
    assert_eq!(
        kinds(&writer.read(None, None, 3, 1100).unwrap()),
        [TunNetworkChanged]
    );
    writer.flush(&[], false, false, 1200).unwrap();
    assert!(
        cache
            .db
            .begin_read()
            .unwrap()
            .open_table(EVENTS)
            .unwrap()
            .is_empty()
            .unwrap()
    );
    assert_eq!(cache.get_storage("unrelated").unwrap().unwrap(), b"keep");
}

#[tokio::test]
async fn locked_database_cannot_block_record_or_evict_accepted_events() {
    let dir = tempfile::tempdir().unwrap();
    let cache = store(&dir);
    let blocker = cache.db.begin_write().unwrap();
    let book = Logbook::start(cache.clone(), &enabled());
    for _ in 0..CAPACITY + 17 {
        book.record(Kind::DnsOutage);
    }
    assert_eq!(book.loss_counts(), (17, 0));
    assert!(book.clear().await.is_err());
    drop(blocker);
    book.stop();
    let next = Logbook::start(cache, &enabled());
    let page = next.page(Some(Kind::DnsOutage), None, 10).await.unwrap();
    assert_eq!(page.events[0].count, CAPACITY as u64);
    next.stop();
}

#[tokio::test]
async fn incompatible_table_rolls_back_and_writer_resumes_without_recreating_database() {
    // Introduce a real redb schema error, not a mocked write result.
    const BLOCKER: TableDefinition<u8, u8> = TableDefinition::new("logbook_events_v1");
    let dir = tempfile::tempdir().unwrap();
    let cache = store(&dir);
    cache.set_storage("unrelated", b"keep").unwrap();
    let txn = cache.db.begin_write().unwrap();
    txn.open_table(BLOCKER).unwrap().insert(42, 9).unwrap();
    txn.commit().unwrap();
    let book = Logbook::start(cache.clone(), &enabled());
    book.record(Kind::ScriptFailed);
    assert!(book.page(None, None, 10).await.is_err());
    let (dropped, failures) = book.loss_counts();
    assert_eq!(dropped, 1);
    assert!(failures >= 2);
    let read = cache.db.begin_read().unwrap();
    assert_eq!(
        read.open_table(BLOCKER)
            .unwrap()
            .get(42)
            .unwrap()
            .unwrap()
            .value(),
        9
    );
    assert!(matches!(
        read.open_table(META),
        Err(redb::TableError::TableDoesNotExist(_))
    ));
    let txn = cache.db.begin_write().unwrap();
    txn.delete_table(BLOCKER).unwrap();
    txn.commit().unwrap();
    book.record(Kind::MemoryElevated);
    let page = book.page(None, None, 10).await.unwrap();
    assert!(kinds(&page).contains(&Kind::StorageRecovered));
    assert!(kinds(&page).contains(&Kind::MemoryElevated));
    assert!(!kinds(&page).contains(&Kind::ScriptFailed));
    assert_eq!(page.dropped, 1);
    assert_eq!(cache.get_storage("unrelated").unwrap().unwrap(), b"keep");
    book.stop();
}
