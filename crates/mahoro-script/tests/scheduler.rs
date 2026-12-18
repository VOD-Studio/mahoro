use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{TimeZone, Utc};
use mahoro_script::scheduler::{
    CronSchedule, LifecycleEvent, ScheduledScriptSpec, ScriptScheduler,
};
use mahoro_script::{QuickJsRuntime, ScriptHostServices, ScriptRuntimeConfig, ScriptStore};

#[derive(Default)]
struct MemoryStore(Mutex<BTreeMap<String, String>>);

impl ScriptStore for MemoryStore {
    fn read(&self, key: &str) -> Option<String> {
        self.0.lock().unwrap().get(key).cloned()
    }

    fn write(&self, key: &str, value: &str) -> bool {
        self.0
            .lock()
            .unwrap()
            .insert(key.to_owned(), value.to_owned());
        true
    }

    fn remove(&self, key: &str) -> bool {
        self.0.lock().unwrap().remove(key);
        true
    }

    fn list(&self) -> Vec<(String, String)> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

#[test]
fn cron_parser_handles_5_and_6_field_leap_years_weekdays_and_rejects_malformed() {
    // 5-field: every 15 minutes on Mon-Fri
    let s5 = CronSchedule::parse("*/15 9 * * MON-FRI").unwrap();
    // 2026-12-19 is Saturday -> next match is Monday 2026-12-21 09:00:00 UTC.
    let sat = Utc.with_ymd_and_hms(2026, 12, 19, 10, 0, 0).unwrap();
    assert_eq!(
        s5.next_after(sat),
        Some(Utc.with_ymd_and_hms(2026, 12, 21, 9, 0, 0).unwrap())
    );

    // 6-field: every 10 seconds
    let s6 = CronSchedule::parse("*/10 * * * * *").unwrap();
    let t0 = Utc.with_ymd_and_hms(2026, 12, 18, 12, 0, 5).unwrap();
    assert_eq!(
        s6.next_after(t0),
        Some(Utc.with_ymd_and_hms(2026, 12, 18, 12, 0, 10).unwrap())
    );

    // Leap year boundary: Feb 29 00:00:00 -> 2028-02-29
    let leap = CronSchedule::parse("0 0 29 2 *").unwrap();
    let after_2025 = Utc.with_ymd_and_hms(2025, 3, 1, 0, 0, 0).unwrap();
    assert_eq!(
        leap.next_after(after_2025),
        Some(Utc.with_ymd_and_hms(2028, 2, 29, 0, 0, 0).unwrap())
    );

    // Year rollover: Dec 31 23:59 -> Jan 1 00:00
    let new_year = CronSchedule::parse("0 0 1 JAN *").unwrap();
    let nye = Utc.with_ymd_and_hms(2026, 12, 31, 23, 59, 30).unwrap();
    assert_eq!(
        new_year.next_after(nye),
        Some(Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap())
    );

    // Sunday = 7 alias works identically to 0.
    let sun7 = CronSchedule::parse("0 8 * * 7").unwrap();
    let sat_t = Utc.with_ymd_and_hms(2026, 12, 19, 8, 0, 0).unwrap();
    assert_eq!(
        sun7.next_after(sat_t),
        Some(Utc.with_ymd_and_hms(2026, 12, 20, 8, 0, 0).unwrap())
    );

    // Malformed expressions and impossible dates are rejected cleanly.
    for bad in [
        "",
        "* * *",
        "* * * * * * *",
        "60 * * * *",
        "*/0 * * * *",
        "0 25 * * *",
        "0 0 31 2 *",
        "5-2 * * * *",
    ] {
        assert!(
            CronSchedule::parse(bad).is_err(),
            "expected invalid cron: {bad:?}"
        );
    }
}

#[tokio::test]
async fn scheduler_fires_cron_cancels_cleanly_debounces_events_and_runs_manually() {
    let store = Arc::new(MemoryStore::default());
    let runtime = Arc::new(QuickJsRuntime::new(
        ScriptRuntimeConfig::default(),
        ScriptHostServices {
            store: Some(Arc::clone(&store) as Arc<dyn ScriptStore>),
            ..ScriptHostServices::default()
        },
    ));

    let cron_spec = ScheduledScriptSpec::cron(
        "tick-counter",
        "* * * * * *", // Every second (6-field)
        r#"
        const prev = parseInt($persistentStore.read("ticks") || "0", 10);
        $persistentStore.write(String(prev + 1), "ticks");
        console.log("tick", prev + 1);
        $done();
        "#,
    );
    let event_spec = ScheduledScriptSpec::event(
        "on-reload",
        LifecycleEvent::ConfigReloaded,
        r#"
        const prev = parseInt($persistentStore.read("reloads") || "0", 10);
        $persistentStore.write(String(prev + 1), "reloads");
        console.log("reloaded", prev + 1);
        $done();
        "#,
    );

    let scheduler = ScriptScheduler::new(runtime, vec![cron_spec, event_spec])
        .unwrap()
        .with_event_debounce(Duration::from_millis(200));

    // 1. Manual run executes immediately and returns console logs + duration.
    let run = scheduler.run_script_now("on-reload").await.unwrap();
    assert!(run.ok);
    assert!(run.duration_ms >= 0.0);
    assert_eq!(run.logs.len(), 1);
    assert_eq!(run.logs[0].message, "reloaded 1");
    assert_eq!(store.read("reloads").as_deref(), Some("1"));
    assert!(scheduler.run_script_now("missing").await.is_none());

    // 2. Lifecycle event fires once and debounces rapid duplicates.
    assert_eq!(
        scheduler
            .trigger_event(LifecycleEvent::ConfigReloaded)
            .await,
        1
    );
    assert_eq!(
        scheduler
            .trigger_event(LifecycleEvent::ConfigReloaded)
            .await,
        0
    );
    assert_eq!(store.read("reloads").as_deref(), Some("2"));

    // 3. Cron runs on schedule, then stops firing cleanly after `shutdown()`.
    scheduler.start();
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let ticked = store
                .read("ticks")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0)
                >= 1;
            let recorded = scheduler
                .summaries()
                .iter()
                .find(|s| s.name == "tick-counter")
                .is_some_and(|s| s.run_count >= 1);
            if ticked && recorded {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("cron script fired within 4s");

    scheduler.shutdown();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let count_after_shutdown = store
        .read("ticks")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    tokio::time::sleep(Duration::from_millis(1300)).await;
    let count_later = store
        .read("ticks")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    assert_eq!(
        count_after_shutdown, count_later,
        "canceled cron schedule must stop firing after shutdown"
    );

    let summaries = scheduler.summaries();
    assert_eq!(summaries.len(), 2);
    assert!(
        summaries
            .iter()
            .find(|s| s.name == "tick-counter")
            .unwrap()
            .run_count
            >= 1
    );
    assert_eq!(
        summaries
            .iter()
            .find(|s| s.name == "on-reload")
            .unwrap()
            .run_count,
        2
    );
}
