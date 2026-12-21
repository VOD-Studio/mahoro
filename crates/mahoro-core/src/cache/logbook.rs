//! Opt-in operational history. The producer boundary cannot carry strings, addresses,
//! URLs, payloads or arbitrary IDs. A single consumer orders writes, reads and clears.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata, Table, TableDefinition};
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use super::CacheStore;

// (first Unix ms, sequence) -> (kind, last Unix ms, occurrences). Both tuples have
// fixed width. The budget counts keys and values, not redb pages shared with other data.
type Key = (u64, u64);
type Row = (u8, u64, u64);
const EVENTS: TableDefinition<Key, Row> = TableDefinition::new("logbook_events_v1");
const META: TableDefinition<u8, (u64, bool)> = TableDefinition::new("logbook_session_v1");
const ROW_BYTES: u64 = 33;
const WINDOW_MS: u64 = 60_000;
const CAPACITY: usize = if cfg!(feature = "low-memory") {
    64
} else {
    256
};
const BATCH: usize = 64;
pub const MAX_PAGE: usize = 200;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct Settings {
    pub enable: bool,
    pub max_age_secs: u64,
    pub max_bytes: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enable: false,
            max_age_secs: 7 * 24 * 3600,
            max_bytes: if cfg!(feature = "low-memory") {
                256 * 1024
            } else {
                1024 * 1024
            },
        }
    }
}

impl Settings {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=365 * 24 * 3600).contains(&self.max_age_secs) {
            return Err("logbook.max-age-secs must be in 1..=31536000".into());
        }
        if !(ROW_BYTES * 2..=16 * 1024 * 1024).contains(&self.max_bytes) {
            return Err("logbook.max-bytes must be in 66..=16777216".into());
        }
        Ok(())
    }
}

// On-disk codes are permanent; unknown codes from a newer version are not exposed.
macro_rules! kinds {
    ($($name:ident = $code:literal => $reason:literal),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
        #[serde(rename_all = "kebab-case")]
        #[repr(u8)]
        pub enum Kind { $($name = $code),+ }

        impl Kind {
            fn decode(code: u8) -> Option<Self> {
                match code {
                    $($code => Some(Self::$name),)+
                    _ => None,
                }
            }

            fn reason(self) -> &'static str {
                match self { $(Self::$name => $reason),+ }
            }
        }
    };
}

kinds! {
    Start = 1 => "engine-started",
    CleanStop = 2 => "shutdown-completed",
    UncleanStop = 3 => "previous-session-open",
    Enabled = 4 => "enabled-on-reload",
    Disabled = 5 => "disabled-on-reload",
    Reloaded = 6 => "configuration-applied",
    ReloadFailed = 7 => "configuration-rejected",
    DnsOutage = 8 => "upstream-failed",
    DnsRecovered = 9 => "upstream-available",
    ProxyProviderOutage = 10 => "proxy-update-failed",
    ProxyProviderRecovered = 11 => "proxy-update-succeeded",
    RuleProviderOutage = 12 => "rule-update-failed",
    RuleProviderRecovered = 13 => "rule-update-succeeded",
    GroupSwitch = 14 => "selection-changed",
    GroupOutage = 15 => "group-unavailable",
    GroupRecovered = 16 => "group-available",
    ChainOutage = 17 => "chain-unavailable",
    ChainRecovered = 18 => "chain-available",
    TunNetworkChanged = 19 => "network-changed",
    MemoryNormal = 20 => "pressure-normal",
    MemoryElevated = 21 => "pressure-elevated",
    MemoryCritical = 22 => "pressure-critical",
    ScriptFailed = 23 => "execution-failed",
    ScriptRecovered = 24 => "execution-succeeded",
    StorageRecovered = 25 => "writer-resumed",
    MemoryHigh = 26 => "pressure-high",
}

impl Kind {
    fn failure(self) -> Option<Self> {
        use Kind::*;
        Some(match self {
            ReloadFailed | Reloaded => ReloadFailed,
            DnsOutage | DnsRecovered => DnsOutage,
            ProxyProviderOutage | ProxyProviderRecovered => ProxyProviderOutage,
            RuleProviderOutage | RuleProviderRecovered => RuleProviderOutage,
            GroupOutage | GroupRecovered => GroupOutage,
            ChainOutage | ChainRecovered => ChainOutage,
            ScriptFailed | ScriptRecovered => ScriptFailed,
            _ => return None,
        })
    }
}

#[derive(Debug, Serialize)]
pub struct Event {
    pub id: u64,
    pub first_ms: u64,
    pub last_ms: u64,
    pub count: u64,
    pub kind: Kind,
    pub reason: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Page {
    pub events: Vec<Event>,
    pub next_cursor: Option<String>,
    pub dropped: u64,
    pub write_failures: u64,
}

#[derive(Debug)]
pub struct Unavailable;

#[derive(Debug, Default)]
struct Counters {
    dropped: AtomicU64,
    write_failures: AtomicU64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

type Sample = (Kind, u64);

enum Command {
    Record(Sample),
    Page(
        Option<Kind>,
        Option<Key>,
        usize,
        oneshot::Sender<Result<Page, Unavailable>>,
    ),
    Clear(oneshot::Sender<Result<(), Unavailable>>),
    Reload(Settings),
    Close(Kind),
}

#[derive(Debug)]
struct Worker {
    tx: SyncSender<Command>,
    join: Option<JoinHandle<()>>,
}

#[derive(Debug, Default)]
pub struct Logbook {
    outages: std::sync::atomic::AtomicU32,
    groups: std::sync::Mutex<HashMap<u64, u64>>,
    worker: RwLock<Option<Worker>>,
    counters: Arc<Counters>,
}

impl mahoro_dns::resolver::UpstreamStatus for Logbook {
    fn completed(&self, available: bool) {
        self.outcome(available, Kind::DnsOutage, Kind::DnsRecovered);
    }
}

impl Logbook {
    pub fn start(cache: Arc<CacheStore>, settings: &Settings) -> Arc<Self> {
        Self::launch(cache, settings, Kind::Start)
    }

    pub fn start_on_reload(cache: Arc<CacheStore>, settings: &Settings) -> Arc<Self> {
        Self::launch(cache, settings, Kind::Enabled)
    }

    fn launch(cache: Arc<CacheStore>, settings: &Settings, opening: Kind) -> Arc<Self> {
        let mut book = Self::default();
        if settings.enable {
            let (tx, rx) = mpsc::sync_channel(CAPACITY);
            let writer = Writer::new(cache, settings.clone(), book.counters.clone(), opening);
            let join = thread::Builder::new()
                .name("mahoro-logbook".into())
                .spawn(move || writer.run(rx))
                .ok();
            if join.is_none() {
                book.counters.write_failures.fetch_add(1, Ordering::Relaxed);
            }
            book.worker = RwLock::new(Some(Worker { tx, join }));
        }
        Arc::new(book)
    }

    /// Coalesce failed attempts in the writer; never enqueue steady-state successes.
    pub(crate) fn outcome(&self, ok: bool, failure: Kind, recovered: Kind) {
        let bit = 1u32 << failure as u8;
        if !ok {
            self.outages.fetch_or(bit, Ordering::Relaxed);
            self.record(failure);
        } else if self.outages.load(Ordering::Relaxed) & bit != 0
            && self.outages.fetch_and(!bit, Ordering::Relaxed) & bit != 0
        {
            self.record(recovered);
        }
    }

    pub(crate) fn selected(&self, group: &str, member: &str, explicit: bool) {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let digest = |s: &str| {
            let mut hash = DefaultHasher::new();
            s.hash(&mut hash);
            hash.finish()
        };
        let Ok(mut groups) = self.groups.try_lock() else {
            self.counters.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let (key, value) = (digest(group), digest(member));
        if groups.len() >= 256 && !groups.contains_key(&key) {
            groups.clear();
        }
        if groups
            .insert(key, value)
            .map_or(explicit, |old| old != value)
        {
            self.record(Kind::GroupSwitch);
        }
    }

    /// No lock wait, disk access, formatting or allocation on the forwarding path.
    pub fn record(&self, kind: Kind) {
        if let Ok(worker) = self.worker.try_read() {
            let Some(worker) = worker.as_ref() else {
                return;
            };
            if worker
                .tx
                .try_send(Command::Record((kind, now_ms())))
                .is_ok()
            {
                return;
            }
        }
        self.counters.dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Called only after a successful configuration swap. Preserve the session marker.
    pub fn reload(&self, settings: &Settings) {
        if !settings.enable {
            self.close(Kind::Disabled);
        } else if let Some(worker) = self.worker.read().unwrap().as_ref() {
            let _ = worker.tx.send(Command::Reload(settings.clone()));
        }
    }

    /// Drain all accepted events before closing the session. Merely dropping the last
    /// handle (including unwinding) intentionally leaves the crash marker set.
    pub fn stop(&self) {
        self.close(Kind::CleanStop);
    }

    fn close(&self, kind: Kind) {
        let mut slot = self.worker.write().unwrap();
        if let Some(worker) = slot.take() {
            let _ = worker.tx.send(Command::Close(kind));
            if let Some(join) = worker.join {
                let _ = join.join();
            }
        }
    }

    pub fn loss_counts(&self) -> (u64, u64) {
        (
            self.counters.dropped.load(Ordering::Relaxed),
            self.counters.write_failures.load(Ordering::Relaxed),
        )
    }

    fn submit(&self, command: Command) -> Result<(), Unavailable> {
        let guard = self.worker.try_read().map_err(|_| Unavailable)?;
        let worker = guard.as_ref().ok_or(Unavailable)?;
        worker.tx.try_send(command).map_err(|_| Unavailable)
    }

    pub async fn page(
        &self,
        kind: Option<Kind>,
        before: Option<Key>,
        limit: usize,
    ) -> Result<Page, Unavailable> {
        let (tx, rx) = oneshot::channel();
        self.submit(Command::Page(kind, before, limit.clamp(1, MAX_PAGE), tx))?;
        rx.await.map_err(|_| Unavailable)?
    }

    pub async fn clear(&self) -> Result<(), Unavailable> {
        let (tx, rx) = oneshot::channel();
        self.submit(Command::Clear(tx))?;
        rx.await.map_err(|_| Unavailable)?
    }
}

struct Writer {
    cache: Arc<CacheStore>,
    settings: Settings,
    counters: Arc<Counters>,
    opening: Option<Sample>,
    failures: HashMap<Kind, Key>,
    expires: u64,
    failed: bool,
}

impl Writer {
    fn new(
        cache: Arc<CacheStore>,
        settings: Settings,
        counters: Arc<Counters>,
        kind: Kind,
    ) -> Self {
        Self {
            cache,
            settings,
            counters,
            opening: Some((kind, now_ms())),
            failures: HashMap::new(),
            expires: u64::MAX,
            failed: false,
        }
    }

    fn run(mut self, rx: Receiver<Command>) {
        let _ = self.flush(&[], false, false, now_ms());
        let mut batch = Vec::with_capacity(BATCH);
        loop {
            let wait = self.expires.saturating_sub(now_ms()).clamp(1, 60_000);
            let mut command = match rx.recv_timeout(Duration::from_millis(wait)) {
                Ok(cmd) => Some(cmd),
                Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => None,
            };
            // A controller request or lifecycle command is a FIFO barrier, never part
            // of the preceding transaction (in particular a failed clear cannot eat it).
            while let Some(Command::Record(sample)) = command {
                batch.push(sample);
                command = if batch.len() < BATCH {
                    rx.try_recv().ok()
                } else {
                    None
                };
            }
            let now = now_ms();
            if !batch.is_empty() || now >= self.expires {
                let _ = self.flush(&batch, false, false, now);
                batch.clear();
            }
            match command {
                Some(Command::Reload(settings)) => {
                    self.settings = settings;
                    self.failures.clear();
                    let _ = self.flush(&[(Kind::Reloaded, now)], false, false, now);
                }
                Some(Command::Close(kind)) => {
                    let _ = self.flush(&[(kind, now)], false, true, now);
                    break;
                }
                Some(Command::Clear(reply)) => {
                    let _ = reply.send(self.flush(&[], true, false, now));
                }
                Some(Command::Page(kind, before, limit, reply)) => {
                    if !reply.is_closed() {
                        let _ = reply
                            .send(self.read(kind, before, limit, now).map_err(|_| Unavailable));
                    }
                }
                Some(Command::Record(_)) => unreachable!(),
                None => {}
            }
        }
    }

    fn flush(
        &mut self,
        batch: &[Sample],
        clear: bool,
        close: bool,
        now: u64,
    ) -> Result<(), Unavailable> {
        match self.commit(batch, clear, close, now) {
            Ok(expires) => {
                self.opening = None;
                self.failed = false;
                self.expires = expires;
                Ok(())
            }
            Err(_) => {
                self.counters.write_failures.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .dropped
                    .fetch_add(batch.len() as u64, Ordering::Relaxed);
                self.failures.clear();
                self.failed = true;
                self.expires = now.saturating_add(1000);
                Err(Unavailable)
            }
        }
    }

    fn commit(
        &mut self,
        batch: &[Sample],
        clear: bool,
        close: bool,
        now: u64,
    ) -> Result<u64, redb::Error> {
        let txn = self.cache.db.begin_write()?;
        let expiry;
        {
            let mut meta = txn.open_table(META)?;
            let (mut seq, dirty) = meta.get(0)?.map(|v| v.value()).unwrap_or_default();
            let mut table = txn.open_table(EVENTS)?;
            let age = self.settings.max_age_secs * 1000;
            if clear {
                table.retain(|_, _| false)?;
                self.failures.clear();
            } else {
                let mut append = |sample| {
                    append_event(&mut table, &mut self.failures, &mut seq, sample, age, now)
                };
                if let Some(opening) = self.opening {
                    if dirty {
                        append((Kind::UncleanStop, opening.1))?;
                    }
                    append(opening)?;
                }
                if self.failed {
                    append((Kind::StorageRecovered, now))?;
                }
                for &sample in batch {
                    append(sample)?;
                }
                if let Some(cutoff) = now.checked_sub(age) {
                    table.retain_in(..=(cutoff, u64::MAX), |_, _| false)?;
                }
                while table.len()? > self.settings.max_bytes / ROW_BYTES {
                    table.pop_first()?;
                }
            }
            expiry = table
                .first()?
                .map_or(u64::MAX, |(key, _)| key.value().0.saturating_add(age));
            meta.insert(0, (seq, !close))?;
        }
        txn.commit()?;
        Ok(expiry)
    }

    fn read(
        &self,
        kind: Option<Kind>,
        before: Option<Key>,
        limit: usize,
        now: u64,
    ) -> Result<Page, redb::Error> {
        let txn = self.cache.db.begin_read()?;
        let table = txn.open_table(EVENTS)?;
        let mut events: Vec<Event> = Vec::new();
        let mut next_cursor = None;
        let end = before.unwrap_or((u64::MAX, u64::MAX));
        for row in table.range(..end)?.rev() {
            let (key, value) = row?;
            let (first_ms, id) = key.value();
            if first_ms.saturating_add(self.settings.max_age_secs * 1000) <= now {
                break;
            }
            let (code, last_ms, count) = value.value();
            let Some(decoded) = Kind::decode(code) else {
                continue;
            };
            if kind.is_some_and(|filter| filter != decoded) {
                continue;
            }
            if events.len() == limit {
                let last = &events[limit - 1];
                next_cursor = Some(format!("{}.{}", last.first_ms, last.id));
                break;
            }
            events.push(Event {
                id,
                first_ms,
                last_ms,
                count,
                kind: decoded,
                reason: decoded.reason(),
            });
        }
        Ok(Page {
            events,
            next_cursor,
            dropped: self.counters.dropped.load(Ordering::Relaxed),
            write_failures: self.counters.write_failures.load(Ordering::Relaxed),
        })
    }
}

fn append_event(
    table: &mut Table<'_, Key, Row>,
    failures: &mut HashMap<Kind, Key>,
    seq: &mut u64,
    (kind, at): Sample,
    age: u64,
    now: u64,
) -> Result<(), redb::StorageError> {
    let failure = kind.failure();
    if let Some(source) = failure {
        if kind != source {
            failures.remove(&source);
        } else if let Some(&key) = failures.get(&kind)
            && key.0.saturating_add(age) > now
            && at.saturating_sub(key.0) < WINDOW_MS
        {
            let previous = table.get(key)?.map(|row| row.value());
            if let Some((code, last, count)) = previous {
                table.insert(key, (code, last.max(at), count.saturating_add(1)))?;
                return Ok(());
            }
        }
    }
    *seq += 1;
    let key = (at, *seq);
    table.insert(key, (kind as u8, at, 1))?;
    if failure == Some(kind) {
        failures.insert(kind, key);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
