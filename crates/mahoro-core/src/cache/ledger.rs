//! Opt-in business traffic accounting. Each dimension is a separate daily histogram;
//! there are no persisted flow records or joins between destinations and applications.

use std::borrow::Borrow;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use indexmap::IndexMap;
use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableError};
use serde::{Deserialize, Serialize};
use time::{Date, OffsetDateTime};
use tokio::sync::watch;

use super::{CacheError, CacheStore};
use crate::stats::NewTrackerParams;

#[cfg(test)]
mod tests;

// Julian day, stable dimension ID -> bounded histogram. Do not pre-create either
// table in CacheStore: a disabled ledger must leave even the schema untouched.
const DAYS: TableDefinition<(i32, u8), &[u8]> = TableDefinition::new("traffic_ledger_v1");
const GENERATION: TableDefinition<u8, u64> = TableDefinition::new("traffic_ledger_generation");
const EPOCH_DAY: i32 = 2_440_588;
const MAX_QUERY_DAYS: i32 = 31;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Settings {
    pub enable: bool,
    pub track_host: bool,
    pub track_application: bool,
    pub utc_offset_minutes: i16,
    pub retention_days: u16,
    pub max_keys_per_day: u16,
    pub flush_interval_secs: u16,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: false,
            track_host: false,
            track_application: false,
            utc_offset_minutes: 0,
            retention_days: 30,
            max_keys_per_day: 64,
            flush_interval_secs: 30,
        }
    }
}

impl Settings {
    pub fn validate(&self) -> Result<(), String> {
        let reason = if !(-840..=840).contains(&self.utc_offset_minutes) {
            "utc-offset-minutes must be between -840 and 840"
        } else if !(1..=90).contains(&self.retention_days) {
            "retention-days must be between 1 and 90"
        } else if !(1..=512).contains(&self.max_keys_per_day) {
            "max-keys-per-day must be between 1 and 512"
        } else if u32::from(self.retention_days) * u32::from(self.max_keys_per_day) > 4096 {
            "retention-days times max-keys-per-day must not exceed 4096"
        } else if !(1..=3600).contains(&self.flush_interval_secs) {
            "flush-interval-secs must be between 1 and 3600"
        } else {
            return Ok(());
        };
        Err(format!("traffic-ledger: {reason}"))
    }

    fn day(&self, now: i64) -> i32 {
        EPOCH_DAY + (now + i64::from(self.utc_offset_minutes) * 60).div_euclid(86_400) as i32
    }

    fn allows(&self, group: Group) -> bool {
        match group {
            Group::Host => self.track_host,
            Group::Application => self.track_application,
            _ => true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[repr(u8)]
pub enum Group {
    #[default]
    Total = 0,
    Policy = 1,
    Leaf = 2,
    FrontHop = 3,
    Interface = 4,
    Host = 5,
    Application = 6,
}

const GROUPS: [Group; 7] = [
    Group::Total,
    Group::Policy,
    Group::Leaf,
    Group::FrontHop,
    Group::Interface,
    Group::Host,
    Group::Application,
];

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Query {
    pub from: Option<String>,
    pub to: Option<String>,
    pub group_by: Group,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Snapshot {
    pub from: String,
    pub to: String,
    pub group_by: Group,
    pub utc_offset_minutes: i16,
    pub days: Vec<Daily>,
}

#[derive(Debug, Serialize)]
pub struct Daily {
    pub date: String,
    pub rows: Vec<Row>,
}

#[derive(Debug, Serialize)]
pub struct Row {
    /// Empty is unknown/not applicable. Null is the cardinality overflow bucket.
    pub key: Option<String>,
    #[serde(flatten)]
    pub totals: Totals,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct Totals {
    pub upload: u64,
    pub download: u64,
    pub connections: u64,
}

impl Totals {
    fn add(&mut self, delta: Self) {
        self.upload = self.upload.saturating_add(delta.upload);
        self.download = self.download.saturating_add(delta.download);
        self.connections = self.connections.saturating_add(delta.connections);
    }
}

#[derive(Debug)]
pub enum QueryError {
    Invalid(&'static str),
    Cache(CacheError),
}

impl From<CacheError> for QueryError {
    fn from(error: CacheError) -> Self {
        Self::Cache(error)
    }
}

fn parse_day(value: Option<&str>, default: i32) -> Result<i32, QueryError> {
    let Some(value) = value else {
        return Ok(default);
    };
    let invalid = QueryError::Invalid("expected a date in YYYY-MM-DD format");
    if value.len() != 10
        || !value.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            _ => b.is_ascii_digit(),
        })
    {
        return Err(invalid);
    }
    Date::from_calendar_date(
        value[..4].parse().unwrap(),
        value[5..7]
            .parse::<u8>()
            .unwrap()
            .try_into()
            .map_err(|_| QueryError::Invalid("invalid month"))?,
        value[8..].parse().unwrap(),
    )
    .map(Date::to_julian_day)
    .map_err(|_| invalid)
}

fn date(day: i32) -> String {
    Date::from_julian_day(day).unwrap().to_string()
}

// An independent cap per dimension keeps a burst of new hosts from degrading
// policy, interface or application accounting. Retain first-seen keys in order.
#[derive(Default, Deserialize, Serialize)]
struct Bucket<K: Eq + Hash> {
    keys: IndexMap<K, Totals>,
    overflow: Totals,
}

impl<K: Eq + Hash + Borrow<str>> Bucket<K> {
    fn add(&mut self, name: &Arc<str>, delta: Totals, limit: usize, own: impl FnOnce() -> K) {
        if let Some(total) = self.keys.get_mut(name.as_ref()) {
            total.add(delta);
        } else if self.keys.len() < limit {
            self.keys.insert(own(), delta);
        } else {
            self.overflow.add(delta);
        }
    }

    fn merge(&mut self, other: &Bucket<Arc<str>>, limit: usize, own: impl Fn(&Arc<str>) -> K) {
        for (key, &delta) in &other.keys {
            self.add(key, delta, limit, || own(key));
        }
        self.overflow.add(other.overflow);
    }
}

struct Day {
    number: Option<i32>,
    groups: [Bucket<Arc<str>>; GROUPS.len()],
}

impl Day {
    fn clear(&mut self) {
        self.number = None;
        for bucket in &mut self.groups {
            bucket.keys.clear();
            bucket.overflow = Totals::default();
        }
    }
}

// Both buffers are fully reserved before publication. A midnight, interface
// change or an outstanding disk write must not allocate on a relay transfer.
struct Batch(Vec<Day>);

impl Batch {
    fn new(settings: Settings) -> Self {
        let days = if settings.enable {
            settings.retention_days
        } else {
            0
        };
        Self(
            (0..days)
                .map(|_| Day {
                    number: None,
                    groups: GROUPS.map(|group| {
                        let capacity = if group == Group::Total {
                            1
                        } else if settings.allows(group) {
                            usize::from(settings.max_keys_per_day)
                        } else {
                            0
                        };
                        Bucket {
                            keys: IndexMap::with_capacity(capacity),
                            overflow: Totals::default(),
                        }
                    }),
                })
                .collect(),
        )
    }

    fn day(&mut self, number: i32) -> &mut Day {
        let index = number.rem_euclid(self.0.len() as i32) as usize;
        let day = &mut self.0[index];
        if day.number != Some(number) {
            if day.number.is_some() {
                day.clear();
            }
            day.number = Some(number);
        }
        day
    }

    fn merge(&mut self, source: &Self, settings: Settings, today: i32) {
        for src in &source.0 {
            let Some(number) = src.number else { continue };
            if number <= today - i32::from(settings.retention_days) || number > today {
                continue;
            }
            let dst = self.day(number);
            for group in GROUPS {
                if settings.allows(group) {
                    dst.groups[group as usize].merge(
                        &src.groups[group as usize],
                        usize::from(settings.max_keys_per_day),
                        Arc::clone,
                    );
                }
            }
        }
    }
}

struct Live {
    settings: Settings,
    interface: Arc<str>,
    pending: Batch,
    stopped: bool,
}

impl Live {
    fn add(&mut self, now: i64, recorder: &Recorder, delta: Totals) {
        if self.stopped {
            return;
        }
        let day = self.pending.day(self.settings.day(now));
        for group in GROUPS {
            if !self.settings.allows(group) {
                continue;
            }
            let name = if group == Group::Interface {
                &self.interface
            } else {
                &recorder.names[group as usize]
            };
            day.groups[group as usize].add(
                name,
                delta,
                self.settings.max_keys_per_day.into(),
                || Arc::clone(name),
            );
        }
    }
}

/// Captures only aggregation keys. Bytes are accounted when accepted, never by
/// subtracting a close snapshot, so a close racing a flush cannot bill twice.
pub struct Recorder {
    // Retired configurations must not pin the cache and both batches for the
    // lifetime of a long-lived tracker after the operator disables accounting.
    ledger: Weak<Ledger>,
    names: [Arc<str>; GROUPS.len()],
}

impl Recorder {
    pub fn upload(&self, bytes: i64) {
        if bytes > 0 {
            self.add(Totals {
                upload: bytes as u64,
                ..Totals::default()
            });
        }
    }

    pub fn download(&self, bytes: i64) {
        if bytes > 0 {
            self.add(Totals {
                download: bytes as u64,
                ..Totals::default()
            });
        }
    }

    fn add(&self, delta: Totals) {
        if let Some(ledger) = self.ledger.upgrade() {
            let mut live = ledger.live.lock().unwrap();
            live.add(ledger.now(), self, delta);
        }
    }
}

fn label(value: &str) -> &str {
    if value.len() > 128
        || value.contains(['@', '/', '\\', '?', '#', '=', ':'])
        || value.chars().any(char::is_control)
    {
        ""
    } else {
        value
    }
}

fn domain(value: &str) -> Arc<str> {
    let value = value.strip_suffix('.').unwrap_or(value);
    if value.len() > 253
        || value.parse::<IpAddr>().is_ok()
        || !value.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Arc::default();
    }
    let mut name = Arc::<str>::from(value);
    Arc::get_mut(&mut name).unwrap().make_ascii_lowercase();
    name
}

struct Writer {
    spare: Batch,
    generation: Option<u64>,
    pruned: Option<i32>,
}

/// Only blocking workers take `writer`. No code holds `live` during redb I/O.
pub struct Ledger {
    cache: Arc<CacheStore>,
    live: Mutex<Live>,
    writer: Mutex<Writer>,
    interval: watch::Sender<u16>,
    #[cfg(test)]
    clock: mahoro_common::atomic::AtomicI64,
}

fn db(error: impl std::fmt::Display) -> CacheError {
    CacheError::Db(error.to_string())
}

fn generation(cache: &CacheStore) -> Result<u64, CacheError> {
    let txn = cache.db.begin_read().map_err(db)?;
    match txn.open_table(GENERATION) {
        Ok(table) => Ok(table.get(0).map_err(db)?.map_or(0, |g| g.value())),
        Err(TableError::TableDoesNotExist(_)) => Ok(0),
        Err(error) => Err(db(error)),
    }
}

impl Ledger {
    /// Start after committing the configuration, never while validating a candidate.
    pub fn start(cache: Arc<CacheStore>, settings: &Settings) -> Arc<Self> {
        let mut settings = *settings;
        settings.enable &= settings.validate().is_ok();
        let (interval, mut rx) = watch::channel(settings.flush_interval_secs);
        let ledger = Arc::new(Self {
            writer: Mutex::new(Writer {
                spare: Batch::new(settings),
                generation: settings.enable.then(|| generation(&cache).ok()).flatten(),
                pruned: None,
            }),
            cache,
            live: Mutex::new(Live {
                settings,
                interface: Arc::default(),
                pending: Batch::new(settings),
                stopped: !settings.enable,
            }),
            interval,
            #[cfg(test)]
            clock: mahoro_common::atomic::AtomicI64::new(i64::MIN),
        });
        if settings.enable {
            let weak = Arc::downgrade(&ledger);
            tokio::spawn(async move {
                loop {
                    let secs = *rx.borrow_and_update();
                    if secs == 0 {
                        break;
                    }
                    tokio::select! {
                        changed = rx.changed() => if changed.is_err() { break },
                        () = tokio::time::sleep(Duration::from_secs(secs.into())) => {
                            let Some(ledger) = weak.upgrade() else { break };
                            // A failed batch is restored for the next tick. Queries and
                            // shutdown surface persistent failures to the caller.
                            let _ = ledger.flush().await;
                        }
                    }
                }
            });
        }
        ledger
    }

    fn now(&self) -> i64 {
        #[cfg(test)]
        {
            let value = self.clock.load(std::sync::atomic::Ordering::Relaxed);
            if value != i64::MIN {
                return value;
            }
        }
        OffsetDateTime::now_utc().unix_timestamp()
    }

    pub fn set_interface(&self, interface: &str) {
        self.live.lock().unwrap().interface = Arc::from(label(interface));
    }

    pub fn record(
        self: &Arc<Self>,
        params: &NewTrackerParams,
        front_hop: Option<&str>,
    ) -> Option<Recorder> {
        if !params.push_to_manager {
            return None;
        }
        let mut live = self.live.lock().unwrap();
        if live.stopped {
            return None;
        }
        let empty = Arc::<str>::default();
        let recorder = Recorder {
            ledger: Arc::downgrade(self),
            names: [
                Arc::clone(&empty),
                Arc::from(label(params.chains.last().map_or("", String::as_str))),
                Arc::from(label(params.chains.first().map_or("", String::as_str))),
                Arc::from(label(front_hop.unwrap_or_default())),
                Arc::clone(&empty),
                if live.settings.track_host {
                    domain(params.metadata.rule_host())
                } else {
                    Arc::clone(&empty)
                },
                if live.settings.track_application {
                    Arc::from(label(&params.metadata.process))
                } else {
                    empty
                },
            ],
        };
        live.add(
            self.now(),
            &recorder,
            Totals {
                upload: params.initial_upload.max(0) as u64,
                download: params.initial_download.max(0) as u64,
                connections: 1,
            },
        );
        Some(recorder)
    }

    pub async fn flush(self: &Arc<Self>) -> Result<(), CacheError> {
        let ledger = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let mut writer = ledger.writer.lock().unwrap();
            ledger.commit(&mut writer, false)
        })
        .await
        .map_err(db)?
    }

    /// Stop old recorders before a final flush. Never reactivate this instance.
    pub async fn shutdown(self: &Arc<Self>) -> Result<(), CacheError> {
        self.live.lock().unwrap().stopped = true;
        self.interval.send_replace(0);
        self.flush().await
    }

    pub async fn reconfigure(self: &Arc<Self>, settings: &Settings) -> Result<(), CacheError> {
        settings.validate().map_err(db)?;
        if !settings.enable {
            return self.shutdown().await;
        }
        let settings = *settings;
        let ledger = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let mut writer = ledger.writer.lock().unwrap();
            if ledger.live.lock().unwrap().settings == settings {
                return Ok(());
            }
            let mut pending = Batch::new(settings);
            let spare = Batch::new(settings);
            {
                let mut live = ledger.live.lock().unwrap();
                if live.stopped {
                    return Err(db("ledger stopped"));
                }
                // A disabled private projection cannot be written later, even
                // if an earlier disk failure left it pending in memory.
                pending.merge(&live.pending, settings, settings.day(ledger.now()));
                live.pending = pending;
                live.settings = settings;
                ledger.interval.send_replace(settings.flush_interval_secs);
            }
            writer.spare = spare;
            writer.pruned = None;
            ledger.commit(&mut writer, false)
        })
        .await
        .map_err(db)?
    }

    pub async fn clear(self: &Arc<Self>) -> Result<(), CacheError> {
        let ledger = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let mut writer = ledger.writer.lock().unwrap();
            ledger.commit(&mut writer, true)
        })
        .await
        .map_err(db)?
    }

    // The swap is the snapshot/clear boundary. During I/O new transfers land in
    // the other buffer. On failure put both sides of the boundary back together.
    fn commit(&self, writer: &mut Writer, clear: bool) -> Result<(), CacheError> {
        let mut live = self.live.lock().unwrap();
        let settings = live.settings;
        if !settings.enable || (clear && live.stopped) {
            return Err(db("ledger disabled"));
        }
        let today = settings.day(self.now());
        if !clear
            && writer.pruned == Some(today)
            && live.pending.0.iter().all(|day| day.number.is_none())
        {
            return Ok(());
        }
        std::mem::swap(&mut live.pending, &mut writer.spare);
        drop(live);
        let result = writer.persist(&self.cache, settings, today, clear);
        if result.is_err() {
            let mut live = self.live.lock().unwrap();
            let current = settings.day(self.now());
            writer.spare.merge(&live.pending, settings, current);
            std::mem::swap(&mut live.pending, &mut writer.spare);
        }
        for day in &mut writer.spare.0 {
            if day.number.is_some() {
                day.clear();
            }
        }
        result
    }

    pub async fn query(self: &Arc<Self>, query: Query) -> Result<Snapshot, QueryError> {
        let ledger = Arc::clone(self);
        tokio::task::spawn_blocking(move || ledger.snapshot(query))
            .await
            .map_err(db)?
    }

    fn snapshot(&self, query: Query) -> Result<Snapshot, QueryError> {
        let mut writer = self.writer.lock().unwrap();
        let live = self.live.lock().unwrap();
        let settings = live.settings;
        if live.stopped || !settings.allows(query.group_by) {
            return Err(QueryError::Invalid("traffic ledger dimension is disabled"));
        }
        let today = settings.day(self.now());
        drop(live);
        let to = parse_day(query.to.as_deref(), today)?;
        let from = parse_day(query.from.as_deref(), to)?;
        if !(0..MAX_QUERY_DAYS).contains(&(to - from)) {
            return Err(QueryError::Invalid(
                "expected an inclusive range of 1 to 31 days",
            ));
        }
        self.commit(&mut writer, false)?;
        let txn = self.cache.db.begin_read().map_err(db)?;
        let table = txn.open_table(DAYS).map_err(db)?;
        let mut days = Vec::new();
        for number in from..=to {
            if let Some(bytes) = table.get((number, query.group_by as u8)).map_err(db)? {
                let bucket: Bucket<String> = serde_json::from_slice(bytes.value()).map_err(db)?;
                let mut rows: Vec<_> = bucket
                    .keys
                    .into_iter()
                    .map(|(key, totals)| Row {
                        key: Some(key),
                        totals,
                    })
                    .collect();
                if bucket.overflow != Totals::default() {
                    rows.push(Row {
                        key: None,
                        totals: bucket.overflow,
                    });
                }
                days.push(Daily {
                    date: date(number),
                    rows,
                });
            }
        }
        Ok(Snapshot {
            from: date(from),
            to: date(to),
            group_by: query.group_by,
            utc_offset_minutes: settings.utc_offset_minutes,
            days,
        })
    }
}

impl Writer {
    fn persist(
        &mut self,
        cache: &CacheStore,
        settings: Settings,
        today: i32,
        clear: bool,
    ) -> Result<(), CacheError> {
        let generation = self
            .generation
            .ok_or_else(|| db("ledger generation unavailable"))?;
        let txn = cache.db.begin_write().map_err(db)?;
        {
            let mut epoch = txn.open_table(GENERATION).map_err(db)?;
            let current = epoch.get(0).map_err(db)?.map_or(0, |g| g.value());
            if generation != current {
                return Err(db("stale ledger generation"));
            }
            if clear {
                epoch.insert(0, generation.wrapping_add(1)).map_err(db)?;
            }
        }
        {
            let mut table = txn.open_table(DAYS).map_err(db)?;
            let earliest = today + 1 - i32::from(settings.retention_days);
            let limit = usize::from(settings.max_keys_per_day);
            if clear || self.pruned != Some(today) {
                table
                    .retain(|(day, _), _| !clear && (earliest..=today).contains(&day))
                    .map_err(db)?;
            }
            // A smaller limit on restart or reload also bounds inactive days.
            if !clear && self.pruned.is_none() {
                let mut reduced = Vec::new();
                for entry in table.iter().map_err(db)? {
                    let (key, bytes) = entry.map_err(db)?;
                    let mut bucket: Bucket<String> =
                        serde_json::from_slice(bytes.value()).map_err(db)?;
                    if bucket.keys.len() > limit {
                        for (_, totals) in bucket.keys.drain(limit..) {
                            bucket.overflow.add(totals);
                        }
                        reduced.push((key.value(), serde_json::to_vec(&bucket).map_err(db)?));
                    }
                }
                for (key, bytes) in reduced {
                    table.insert(key, bytes.as_slice()).map_err(db)?;
                }
            }
            if !clear {
                for day in &self.spare.0 {
                    let Some(number) = day.number else { continue };
                    if !(earliest..=today).contains(&number) {
                        continue;
                    }
                    for group in GROUPS {
                        let delta = &day.groups[group as usize];
                        if delta.keys.is_empty() {
                            continue;
                        }
                        let key = (number, group as u8);
                        let mut bucket: Bucket<String> = match table.get(key).map_err(db)? {
                            Some(bytes) => serde_json::from_slice(bytes.value()).map_err(db)?,
                            None => Bucket::default(),
                        };
                        bucket.merge(delta, limit, |key| key.to_string());
                        let bytes = serde_json::to_vec(&bucket).map_err(db)?;
                        table.insert(key, bytes.as_slice()).map_err(db)?;
                    }
                }
            }
        }
        txn.commit().map_err(db)?;
        if clear {
            self.generation = Some(generation.wrapping_add(1));
        }
        self.pruned = Some(today);
        Ok(())
    }
}
