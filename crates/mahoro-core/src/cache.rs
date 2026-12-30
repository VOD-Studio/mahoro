//! Persistent local KV cache backed by pure-Rust `redb` (ADR-009).
//!
//! Replaces `reference/mihomo/component/profile/` and `component/profile/cachefile/`
//! (`bbolt` → `mahoro-cache.redb`) with full semantic parity across all 6 tables:
//! `selected`, `fakeip`, `fakeip6`, `storage`, `etag`, and `subscriptioninfo`.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, TryLockError, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mahoro_dns::fakeip::FakeIpLeaseStore;
use redb::{
    Database, ReadTransaction, ReadableDatabase, ReadableTable, StorageError, TableDefinition,
    TransactionError, WriteTransaction,
};

pub mod logbook;
#[cfg(feature = "embed")]
pub(crate) mod rules;

/// Default cache filename in the Mahoro home directory (ADR-009).
pub const DEFAULT_CACHE_FILENAME: &str = "mahoro-cache.redb";

/// Maximum total byte budget across all entries in the `/storage` table (1 MiB, matches mihomo).
pub const STORAGE_SIZE_LIMIT: usize = 1024 * 1024;
/// Maximum byte length of a `/storage/{key}` key (64 bytes, matches mihomo).
pub const STORAGE_KEY_SIZE_LIMIT: usize = 64;
/// Maximum number of entries in the `/storage` table (matches mihomo).
pub const MAX_STORAGE_ENTRIES: usize = STORAGE_SIZE_LIMIT / STORAGE_KEY_SIZE_LIMIT;

/// Maximum byte length of a `$persistentStore` key in `script_store` (256 bytes).
pub const SCRIPT_STORE_KEY_SIZE_LIMIT: usize = 256;
/// Maximum byte length of a single `$persistentStore` value in `script_store` (256 KiB).
pub const SCRIPT_STORE_VALUE_SIZE_LIMIT: usize = 256 * 1024;
/// Maximum total byte budget across all entries in `script_store` (16 MiB).
pub const SCRIPT_STORE_TOTAL_SIZE_LIMIT: usize = 16 * 1024 * 1024;

// A busy ledger must not grow redb's page cache to its 1 GiB default.
const PAGE_CACHE_BYTES: usize = if cfg!(feature = "embed") {
    4 * 1024 * 1024
} else if cfg!(feature = "low-memory") {
    8 * 1024 * 1024
} else {
    64 * 1024 * 1024
};

pub mod ledger;

const TABLE_SELECTED: TableDefinition<&str, &str> = TableDefinition::new("selected");
const TABLE_FAKEIP_HOST: TableDefinition<&str, &[u8]> = TableDefinition::new("fakeip_host");
const TABLE_FAKEIP_IP: TableDefinition<&[u8], &str> = TableDefinition::new("fakeip_ip");
const TABLE_FAKEIP6_HOST: TableDefinition<&str, &[u8]> = TableDefinition::new("fakeip6_host");
const TABLE_FAKEIP6_IP: TableDefinition<&[u8], &str> = TableDefinition::new("fakeip6_ip");
const TABLE_FAKEIP_CURSOR: TableDefinition<u8, &[u8]> = TableDefinition::new("fakeip_cursor");
const TABLE_STORAGE: TableDefinition<&str, &[u8]> = TableDefinition::new("storage");
const TABLE_ETAG: TableDefinition<&str, &[u8]> = TableDefinition::new("etag");
const TABLE_SUBSCRIPTION_INFO: TableDefinition<&str, &str> =
    TableDefinition::new("subscriptioninfo");
const TABLE_SCRIPT_STORE: TableDefinition<&str, &str> = TableDefinition::new("script_store");

/// Error returned by [`CacheStore`] operations.
#[derive(Debug)]
pub enum CacheError {
    /// Underlying `redb` database error.
    Db(String),
    /// Existing database file failed `redb` header or integrity validation.
    Corrupt(String),
    /// Filesystem I/O error while preparing or recovering the database file.
    Io(std::io::Error),
    /// Key or payload exceeded mihomo `/storage` size constraints.
    LimitExceeded(&'static str),
}

impl fmt::Display for CacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Db(msg) | Self::Corrupt(msg) => write!(f, "cache database error: {msg}"),
            Self::Io(err) => write!(f, "cache I/O error: {err}"),
            Self::LimitExceeded(msg) => write!(f, "cache limit exceeded: {msg}"),
        }
    }
}

impl std::error::Error for CacheError {}

impl From<std::io::Error> for CacheError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Cached ETag + SHA-256 content hash + last-updated UNIX timestamp (seconds).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EtagWithHash {
    pub hash: [u8; 32],
    pub etag: String,
    pub updated_unix_secs: u64,
}

impl EtagWithHash {
    fn encode(&self) -> Vec<u8> {
        let etag_bytes = self.etag.as_bytes();
        let mut out = Vec::with_capacity(32 + 8 + 4 + etag_bytes.len());
        out.extend_from_slice(&self.hash);
        out.extend_from_slice(&self.updated_unix_secs.to_be_bytes());
        out.extend_from_slice(&(etag_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(etag_bytes);
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 44 {
            return None;
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&bytes[0..32]);
        let updated_unix_secs = u64::from_be_bytes(bytes[32..40].try_into().ok()?);
        let etag_len = u32::from_be_bytes(bytes[40..44].try_into().ok()?) as usize;
        if bytes.len() != 44 + etag_len {
            return None;
        }
        let etag = std::str::from_utf8(&bytes[44..]).ok()?.to_string();
        Some(Self {
            hash,
            etag,
            updated_unix_secs,
        })
    }
}

struct CacheDatabase {
    path: Option<PathBuf>,
    session: RwLock<Session>,
}

struct Session {
    database: Option<Database>,
    last_reopen: Option<Instant>,
}

impl CacheDatabase {
    fn begin_read(&self) -> Result<ReadTransaction, redb::Error> {
        self.begin(Database::begin_read)
    }

    fn begin_write(&self) -> Result<WriteTransaction, redb::Error> {
        self.begin(Database::begin_write)
    }

    // After a backend I/O failure redb permanently refuses new writes on this
    // handle. Reopen only for a *new* transaction: never replay a failed commit.
    fn begin<T>(
        &self,
        start: fn(&Database) -> Result<T, TransactionError>,
    ) -> Result<T, redb::Error> {
        let session = self.session.try_read().map_err(session_error)?;
        if let Some(db) = &session.database {
            match start(db) {
                Err(TransactionError::Storage(StorageError::PreviousIo)) => {}
                other => return other.map_err(Into::into),
            }
        }
        let path = self.path.as_deref().ok_or(StorageError::PreviousIo)?;
        let previous = session.last_reopen;
        drop(session);

        // Do not wait behind another recovery or transactions that are still
        // starting. A stale contender cannot close a freshly replaced handle.
        let mut session = self.session.try_write().map_err(session_error)?;
        if session.last_reopen != previous
            || previous.is_some_and(|t| t.elapsed() < Duration::from_secs(1))
        {
            return Err(StorageError::PreviousIo.into());
        }
        drop(session.database.take());
        let opened = Database::builder()
            .set_cache_size(PAGE_CACHE_BYTES)
            .open(path);
        session.last_reopen = Some(Instant::now());
        let db = session.database.insert(opened?);
        let result = start(db).map_err(Into::into);
        drop(session);
        eprintln!(
            "cache: reopened {} after storage I/O failure",
            path.display()
        );
        result
    }
}

#[track_caller]
fn session_error<T>(error: TryLockError<T>) -> redb::Error {
    match error {
        TryLockError::WouldBlock => TransactionError::WouldBlock.into(),
        TryLockError::Poisoned(_) => {
            StorageError::LockPoisoned(std::panic::Location::caller()).into()
        }
    }
}

/// 本地 redb 缓存，默认使用磁盘文件 `mahoro-cache.redb`。
pub struct CacheStore {
    db: CacheDatabase,
    #[cfg(feature = "embed")]
    rule_hits: std::sync::atomic::AtomicUsize,
    // None 表示由宿主管理选择，配置热切换也不能启用全局 selected 表。
    store_selected: Option<AtomicBool>,
    active_fakeip_ranges: RwLock<ActiveFakeIpRanges>,
}

#[derive(Default)]
struct ActiveFakeIpRanges {
    // Standalone tunnels can use the cache without a range-publishing executor.
    ranges: Option<[Option<Range<IpAddr>>; 2]>,
    // A weak reference identifies a pool without keeping its cache alive.
    owners: [Weak<PersistentFakeIp>; 2],
    prepared: [Option<Weak<PersistentFakeIp>>; 2],
}

impl fmt::Debug for CacheStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CacheStore")
            .field("path", &self.db.path)
            .field("store_selected", &self.store_selected())
            .finish()
    }
}

impl CacheStore {
    /// Opens or creates a `redb` cache file at `path`.
    ///
    /// Quarantine a corrupt database before recreating it. Lock, I/O and
    /// upgrade errors must never detach a live or recoverable database.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CacheError> {
        Self::open_disk(path.as_ref(), Some(AtomicBool::new(true)))
    }

    /// 打开磁盘缓存，但始终不读写全局节点选择。打开失败时保留原文件。
    #[cfg(feature = "embed")]
    pub fn open_without_selections(path: impl AsRef<Path>) -> Result<Self, CacheError> {
        Self::open_disk(path.as_ref(), None)
    }

    /// 创建独立的纯内存缓存，不使用临时文件，也不保存全局节点选择。
    #[cfg(feature = "embed")]
    pub fn in_memory() -> Result<Self, CacheError> {
        let db = Database::builder()
            .set_cache_size(PAGE_CACHE_BYTES)
            .create_with_backend(redb::backends::InMemoryBackend::new())
            .map_err(|e| CacheError::Db(e.to_string()))?;
        Self::initialize(db, None, None)
    }

    fn create_disk_db(path: &Path) -> Result<Database, redb::DatabaseError> {
        Database::builder()
            .set_cache_size(PAGE_CACHE_BYTES)
            .create(path)
    }

    fn corrupt(error: &redb::DatabaseError) -> bool {
        match error {
            redb::DatabaseError::Storage(redb::StorageError::Corrupted(_)) => true,
            redb::DatabaseError::Storage(redb::StorageError::Io(error)) => {
                error.kind() == io::ErrorKind::InvalidData
            }
            _ => false,
        }
    }

    fn open_disk(path: &Path, store_selected: Option<AtomicBool>) -> Result<Self, CacheError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let db = match Self::create_disk_db(path) {
            Ok(db) => db,
            Err(error) if store_selected.is_some() && Self::corrupt(&error) => {
                if !path.symlink_metadata()?.is_file() {
                    return Err(CacheError::Db(error.to_string()));
                }
                // A hard link claims the single recovery slot without overwriting
                // an earlier backup. Only the winning opener may unlink the name.
                let backup = path.with_added_extension("corrupt");
                std::fs::hard_link(path, &backup).map_err(|err| {
                    CacheError::Db(format!("{error}; preserve {}: {err}", backup.display()))
                })?;
                eprintln!("cache: {error}; preserved original at {}", backup.display());
                std::fs::remove_file(path)?;
                Self::create_disk_db(path)
                    .map_err(|err| CacheError::Db(format!("recreate {}: {err}", path.display())))?
            }
            Err(err) if Self::corrupt(&err) => return Err(CacheError::Corrupt(err.to_string())),
            Err(err) => return Err(CacheError::Db(err.to_string())),
        };
        Self::initialize(db, Some(path.to_path_buf()), store_selected)
    }

    fn initialize(
        db: Database,
        path: Option<PathBuf>,
        store_selected: Option<AtomicBool>,
    ) -> Result<Self, CacheError> {
        // 已初始化的库只核对表类型，不提交空写事务或丢掉上次提交的快速恢复信息。
        let read = db.begin_read().map_err(|e| CacheError::Db(e.to_string()))?;
        let mut write = None;
        macro_rules! ensure {
            ($table:expr) => {
                match read.open_table($table) {
                    Ok(_) => {}
                    Err(redb::TableError::TableDoesNotExist(_)) => {
                        let txn = match &write {
                            Some(txn) => txn,
                            None => write.insert(
                                db.begin_write()
                                    .map_err(|e| CacheError::Db(e.to_string()))?,
                            ),
                        };
                        txn.open_table($table)
                            .map_err(|e| CacheError::Db(e.to_string()))?;
                    }
                    Err(e) => return Err(CacheError::Db(e.to_string())),
                }
            };
        }
        if store_selected.is_some() {
            ensure!(TABLE_SELECTED);
        }
        ensure!(TABLE_FAKEIP_HOST);
        ensure!(TABLE_FAKEIP_IP);
        ensure!(TABLE_FAKEIP6_HOST);
        ensure!(TABLE_FAKEIP6_IP);
        ensure!(TABLE_FAKEIP_CURSOR);
        ensure!(TABLE_STORAGE);
        ensure!(TABLE_ETAG);
        ensure!(TABLE_SUBSCRIPTION_INFO);
        ensure!(TABLE_SCRIPT_STORE);
        drop(read);
        if let Some(write) = write {
            write.commit().map_err(|e| CacheError::Db(e.to_string()))?;
        }

        Ok(Self {
            db: CacheDatabase {
                path,
                session: RwLock::new(Session {
                    database: Some(db),
                    last_reopen: None,
                }),
            },
            #[cfg(feature = "embed")]
            rule_hits: std::sync::atomic::AtomicUsize::new(0),
            store_selected,
            active_fakeip_ranges: RwLock::default(),
        })
    }

    /// Returns the filesystem path of the cache database.
    #[cfg(not(feature = "embed"))]
    pub fn path(&self) -> &Path {
        self.db
            .path
            .as_deref()
            .expect("non-embed cache is disk-backed")
    }

    /// 返回磁盘缓存的文件路径；纯内存缓存没有路径。
    #[cfg(feature = "embed")]
    pub fn path(&self) -> Option<&Path> {
        self.db.path.as_deref()
    }

    /// 按配置更新节点选择开关。宿主禁用全局选择时忽略此设置。
    pub fn set_store_selected(&self, enabled: bool) {
        if let Some(toggle) = &self.store_selected {
            toggle.store(enabled, Ordering::Relaxed);
        }
    }

    /// Returns whether `profile.store-selected` is currently enabled.
    pub fn store_selected(&self) -> bool {
        self.store_selected
            .as_ref()
            .is_some_and(|toggle| toggle.load(Ordering::Relaxed))
    }

    // -------------------------------------------------------------------------
    // `selected` table (proxy group -> selected proxy name)
    // -------------------------------------------------------------------------

    /// Persists the selected proxy for `group` when `store_selected` is enabled.
    pub fn set_selected(&self, group: &str, selected: &str) -> Result<(), CacheError> {
        if !self.store_selected() {
            return Ok(());
        }
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        {
            let mut table = write_txn
                .open_table(TABLE_SELECTED)
                .map_err(|e| CacheError::Db(e.to_string()))?;
            table
                .insert(group, selected)
                .map_err(|e| CacheError::Db(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        Ok(())
    }

    /// Loads all persisted `group -> selected` entries (empty if `store_selected` is disabled).
    pub fn selected_map(&self) -> Result<HashMap<String, String>, CacheError> {
        self.selected_map_for(self.store_selected())
    }

    /// Reads selections using the profile being built during configuration reload.
    pub(crate) fn selected_map_for(
        &self,
        store_selected: bool,
    ) -> Result<HashMap<String, String>, CacheError> {
        if !store_selected || self.store_selected.is_none() {
            return Ok(HashMap::new());
        }
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let table = read_txn
            .open_table(TABLE_SELECTED)
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let mut out = HashMap::new();
        for item in table.iter().map_err(|e| CacheError::Db(e.to_string()))? {
            let (k, v) = item.map_err(|e| CacheError::Db(e.to_string()))?;
            out.insert(k.value().to_string(), v.value().to_string());
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // `fakeip` / `fakeip6` bidirectional lease tables
    // -------------------------------------------------------------------------

    /// Returns a view over the IPv4 FakeIP lease tables.
    pub fn fakeip_v4(&self) -> FakeIpStore<'_> {
        FakeIpStore {
            db: &self.db,
            host_table: TABLE_FAKEIP_HOST,
            ip_table: TABLE_FAKEIP_IP,
            address_family: 4,
        }
    }

    /// Returns a view over the IPv6 FakeIP lease tables.
    pub fn fakeip_v6(&self) -> FakeIpStore<'_> {
        FakeIpStore {
            db: &self.db,
            host_table: TABLE_FAKEIP6_HOST,
            ip_table: TABLE_FAKEIP6_IP,
            address_family: 6,
        }
    }

    pub(crate) fn persistent_fakeip(self: &Arc<Self>, ipv6: bool) -> Arc<dyn FakeIpLeaseStore> {
        let pool = Arc::new(PersistentFakeIp {
            cache: self.clone(),
            ipv6,
        });
        // Reload builds one candidate per family before publication. A failed
        // build must not retire the running resolver or claim its leases.
        self.active_fakeip_ranges
            .write()
            .expect("FakeIP ranges lock")
            .prepared[usize::from(ipv6)] = Some(Arc::downgrade(&pool));
        pool
    }

    /// Publishes the prepared pools after a successful, serialized tunnel build.
    /// Retired DNS tasks must stay retired even when a later pool reuses their range.
    pub fn set_fakeip_ranges(&self, ranges: [Option<Range<IpAddr>>; 2]) {
        let mut active = self
            .active_fakeip_ranges
            .write()
            .expect("FakeIP ranges lock");
        for (family, range) in ranges.iter().enumerate() {
            if let Some(owner) = active.prepared[family].take() {
                active.owners[family] = owner;
            } else if active
                .ranges
                .as_ref()
                .is_some_and(|old| &old[family] != range)
            {
                active.owners[family] = Weak::new();
            }
        }
        active.ranges = Some(ranges);
    }

    // -------------------------------------------------------------------------
    // `script_store` table (isolated `$persistentStore` KV with 16 MiB cap)
    // -------------------------------------------------------------------------

    /// Reads the stored string value for `key` from the isolated `script_store` table.
    pub fn get_script_store(&self, key: &str) -> Result<Option<String>, CacheError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let table = read_txn
            .open_table(TABLE_SCRIPT_STORE)
            .map_err(|e| CacheError::Db(e.to_string()))?;
        Ok(table
            .get(key)
            .map_err(|e| CacheError::Db(e.to_string()))?
            .map(|guard| guard.value().to_owned()))
    }

    /// Writes `value` under `key` into the isolated `script_store` table, enforcing
    /// [`SCRIPT_STORE_KEY_SIZE_LIMIT`], [`SCRIPT_STORE_VALUE_SIZE_LIMIT`], and
    /// [`SCRIPT_STORE_TOTAL_SIZE_LIMIT`].
    pub fn set_script_store(&self, key: &str, value: &str) -> Result<(), CacheError> {
        self.set_script_store_with_limit(key, value, SCRIPT_STORE_TOTAL_SIZE_LIMIT)
    }

    /// Writes `value` under `key` into `script_store` with an explicit total table byte budget.
    pub fn set_script_store_with_limit(
        &self,
        key: &str,
        value: &str,
        total_limit: usize,
    ) -> Result<(), CacheError> {
        if key.is_empty() {
            return Err(CacheError::LimitExceeded(
                "script_store key must not be empty",
            ));
        }
        if key.len() > SCRIPT_STORE_KEY_SIZE_LIMIT {
            return Err(CacheError::LimitExceeded(
                "script_store key exceeds 256-byte limit",
            ));
        }
        if value.len() > SCRIPT_STORE_VALUE_SIZE_LIMIT {
            return Err(CacheError::LimitExceeded(
                "script_store value exceeds 256 KiB limit",
            ));
        }

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        {
            let mut table = write_txn
                .open_table(TABLE_SCRIPT_STORE)
                .map_err(|e| CacheError::Db(e.to_string()))?;
            let mut used_bytes: usize = 0;
            for item in table.iter().map_err(|e| CacheError::Db(e.to_string()))? {
                let (k, v) = item.map_err(|e| CacheError::Db(e.to_string()))?;
                if k.value() != key {
                    used_bytes = used_bytes
                        .saturating_add(k.value().len())
                        .saturating_add(v.value().len());
                }
            }
            let next_total = used_bytes
                .saturating_add(key.len())
                .saturating_add(value.len());
            if next_total > total_limit {
                return Err(CacheError::LimitExceeded(
                    "script_store total byte budget exceeded",
                ));
            }
            table
                .insert(key, value)
                .map_err(|e| CacheError::Db(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        Ok(())
    }

    /// Removes `key` from `script_store`, returning `true` if it existed.
    pub fn delete_script_store(&self, key: &str) -> Result<bool, CacheError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let existed = {
            let mut table = write_txn
                .open_table(TABLE_SCRIPT_STORE)
                .map_err(|e| CacheError::Db(e.to_string()))?;
            table
                .remove(key)
                .map_err(|e| CacheError::Db(e.to_string()))?
                .is_some()
        };
        write_txn
            .commit()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        Ok(existed)
    }

    /// Lists all `(key, value)` entries in `script_store` in sorted key order.
    pub fn list_script_store(&self) -> Result<Vec<(String, String)>, CacheError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let table = read_txn
            .open_table(TABLE_SCRIPT_STORE)
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let mut out = Vec::new();
        for item in table.iter().map_err(|e| CacheError::Db(e.to_string()))? {
            let (k, v) = item.map_err(|e| CacheError::Db(e.to_string()))?;
            out.push((k.value().to_owned(), v.value().to_owned()));
        }
        Ok(out)
    }

    // -------------------------------------------------------------------------
    // `storage` table (External Controller `/storage/{key}` with a 1 MiB cap)
    // -------------------------------------------------------------------------

    /// Reads `/storage` without refreshing the entry's write timestamp, as in Mihomo.
    pub fn get_storage(&self, key: &str) -> Result<Option<Vec<u8>>, CacheError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let table = read_txn
            .open_table(TABLE_STORAGE)
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let Some(guard) = table.get(key).map_err(|e| CacheError::Db(e.to_string()))? else {
            return Ok(None);
        };
        let raw = guard.value();
        let Some((_ts, payload)) = decode_storage_value(raw) else {
            // The snapshot may predate a successful replacement of this key.
            self.remove_storage_entry(key, Some(raw))?;
            return Err(CacheError::Db("malformed storage entry".into()));
        };
        Ok(Some(payload.to_vec()))
    }

    /// Stores `data` under `key`, evicting by oldest write time (then by key)
    /// to stay within Mihomo's 1 MiB byte budget and `MAX_STORAGE_ENTRIES` cap.
    pub fn set_storage(&self, key: &str, data: &[u8]) -> Result<(), CacheError> {
        if key.len() > STORAGE_KEY_SIZE_LIMIT {
            return Err(CacheError::LimitExceeded(
                "storage key exceeds 64-byte limit",
            ));
        }
        if data.len() > STORAGE_SIZE_LIMIT {
            return Err(CacheError::LimitExceeded(
                "storage payload exceeds 1 MiB limit",
            ));
        }
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        {
            let mut table = write_txn
                .open_table(TABLE_STORAGE)
                .map_err(|e| CacheError::Db(e.to_string()))?;

            // Serialize logical write order with the redb transaction. A wall
            // clock rollback must not make a new write the next eviction victim.
            let mut timestamp = current_unix_nanos();
            let mut existing: Vec<(String, u128, usize)> = Vec::new();
            let mut corrupted: Vec<String> = Vec::new();
            let mut used_size: usize = 0;
            let mut entry_count: usize = 0;

            for item in table.iter().map_err(|e| CacheError::Db(e.to_string()))? {
                let (k, v) = item.map_err(|e| CacheError::Db(e.to_string()))?;
                let k_str = k.value().to_string();
                match decode_storage_value(v.value()) {
                    Some((ts, payload)) => {
                        timestamp = timestamp.max(ts.saturating_add(1));
                        if k_str != key {
                            used_size += payload.len();
                            entry_count += 1;
                            existing.push((k_str, ts, payload.len()));
                        }
                    }
                    None => corrupted.push(k_str),
                }
            }

            if !corrupted.is_empty() {
                eprintln!(
                    "cache: removing {} malformed storage entries",
                    corrupted.len()
                );
            }
            for bad in corrupted {
                let _ = table
                    .remove(bad.as_str())
                    .map_err(|e| CacheError::Db(e.to_string()))?;
            }

            if used_size + data.len() > STORAGE_SIZE_LIMIT || entry_count >= MAX_STORAGE_ENTRIES {
                existing.sort_unstable_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            }

            for (old_key, _ts, old_len) in existing {
                if used_size + data.len() <= STORAGE_SIZE_LIMIT && entry_count < MAX_STORAGE_ENTRIES
                {
                    break;
                }
                let _ = table
                    .remove(old_key.as_str())
                    .map_err(|e| CacheError::Db(e.to_string()))?;
                used_size = used_size.saturating_sub(old_len);
                entry_count = entry_count.saturating_sub(1);
            }

            let encoded = encode_storage_value(timestamp, data);
            table
                .insert(key, encoded.as_slice())
                .map_err(|e| CacheError::Db(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        Ok(())
    }

    /// Removes `key` from the `/storage` table if present.
    pub fn delete_storage(&self, key: &str) -> Result<(), CacheError> {
        self.remove_storage_entry(key, None)
    }

    fn remove_storage_entry(&self, key: &str, expected: Option<&[u8]>) -> Result<(), CacheError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        {
            let mut table = write_txn
                .open_table(TABLE_STORAGE)
                .map_err(|e| CacheError::Db(e.to_string()))?;
            if let Some(expected) = expected
                && table
                    .get(key)
                    .map_err(|e| CacheError::Db(e.to_string()))?
                    .is_none_or(|entry| entry.value() != expected)
            {
                return Ok(());
            }
            let _ = table
                .remove(key)
                .map_err(|e| CacheError::Db(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        Ok(())
    }

    // -------------------------------------------------------------------------
    // `etag` table (resource provider ETag + SHA-256 hash)
    // -------------------------------------------------------------------------

    /// Persists the ETag + content hash metadata for a provider URL.
    pub fn set_etag_with_hash(&self, url: &str, value: &EtagWithHash) -> Result<(), CacheError> {
        let encoded = value.encode();
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        {
            let mut table = write_txn
                .open_table(TABLE_ETAG)
                .map_err(|e| CacheError::Db(e.to_string()))?;
            table
                .insert(url, encoded.as_slice())
                .map_err(|e| CacheError::Db(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        Ok(())
    }

    /// Looks up cached ETag + content hash metadata for a provider URL.
    pub fn get_etag_with_hash(&self, url: &str) -> Result<Option<EtagWithHash>, CacheError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let table = read_txn
            .open_table(TABLE_ETAG)
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let Some(guard) = table.get(url).map_err(|e| CacheError::Db(e.to_string()))? else {
            return Ok(None);
        };
        Ok(EtagWithHash::decode(guard.value()))
    }

    // -------------------------------------------------------------------------
    // `subscriptioninfo` table (provider `Subscription-Userinfo` header)
    // -------------------------------------------------------------------------

    /// Persists a proxy provider's `Subscription-Userinfo` header value.
    pub fn set_subscription_info(&self, name: &str, user_info: &str) -> Result<(), CacheError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        {
            let mut table = write_txn
                .open_table(TABLE_SUBSCRIPTION_INFO)
                .map_err(|e| CacheError::Db(e.to_string()))?;
            table
                .insert(name, user_info)
                .map_err(|e| CacheError::Db(e.to_string()))?;
        }
        write_txn
            .commit()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        Ok(())
    }

    /// Retrieves a proxy provider's cached `Subscription-Userinfo` header value.
    pub fn get_subscription_info(&self, name: &str) -> Result<Option<String>, CacheError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let table = read_txn
            .open_table(TABLE_SUBSCRIPTION_INFO)
            .map_err(|e| CacheError::Db(e.to_string()))?;
        Ok(table
            .get(name)
            .map_err(|e| CacheError::Db(e.to_string()))?
            .map(|g| g.value().to_string()))
    }
}

/// Bidirectional host ↔ IP lease table view (IPv4 or IPv6) inside [`CacheStore`].
pub struct FakeIpStore<'a> {
    db: &'a CacheDatabase,
    host_table: TableDefinition<'static, &'static str, &'static [u8]>,
    ip_table: TableDefinition<'static, &'static [u8], &'static str>,
    address_family: u8,
}

impl FakeIpStore<'_> {
    /// Looks up the FakeIP previously assigned to `host`.
    pub fn get_by_host(&self, host: &str) -> Result<Option<IpAddr>, CacheError> {
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let table = read_txn
            .open_table(self.host_table)
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let Some(guard) = table.get(host).map_err(|e| CacheError::Db(e.to_string()))? else {
            return Ok(None);
        };
        Ok(bytes_to_ip(guard.value()))
    }

    /// Looks up the hostname currently leased to `ip`.
    pub fn get_by_ip(&self, ip: IpAddr) -> Result<Option<String>, CacheError> {
        let key = ip_to_bytes(ip);
        let read_txn = self
            .db
            .begin_read()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let table = read_txn
            .open_table(self.ip_table)
            .map_err(|e| CacheError::Db(e.to_string()))?;
        Ok(table
            .get(key.as_slice())
            .map_err(|e| CacheError::Db(e.to_string()))?
            .map(|g| g.value().to_string()))
    }

    /// Atomically persists the bidirectional mapping `host <-> ip`.
    pub fn put_lease(&self, host: &str, ip: IpAddr) -> Result<(), CacheError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        self.write_lease(&write_txn, host, ip)?;
        write_txn
            .commit()
            .map_err(|e| CacheError::Db(e.to_string()))
    }

    fn write_lease(
        &self,
        txn: &WriteTransaction,
        host: &str,
        ip: IpAddr,
    ) -> Result<(), CacheError> {
        let ip = ip_to_bytes(ip);
        let mut htable = txn
            .open_table(self.host_table)
            .map_err(|e| CacheError::Db(e.to_string()))?;
        let mut itable = txn
            .open_table(self.ip_table)
            .map_err(|e| CacheError::Db(e.to_string()))?;

        let previous_ip = htable
            .get(host)
            .map_err(|e| CacheError::Db(e.to_string()))?
            .map(|g| g.value().to_vec());
        if let Some(previous_ip) = previous_ip
            && previous_ip != ip
            && itable
                .get(previous_ip.as_slice())
                .map_err(|e| CacheError::Db(e.to_string()))?
                .is_some_and(|entry| entry.value() == host)
        {
            itable
                .remove(previous_ip.as_slice())
                .map_err(|e| CacheError::Db(e.to_string()))?;
        }
        let previous_host = itable
            .get(ip.as_slice())
            .map_err(|e| CacheError::Db(e.to_string()))?
            .map(|g| g.value().to_string());
        if let Some(previous_host) = previous_host
            && previous_host != host
            && htable
                .get(previous_host.as_str())
                .map_err(|e| CacheError::Db(e.to_string()))?
                .is_some_and(|entry| entry.value() == ip)
        {
            htable
                .remove(previous_host.as_str())
                .map_err(|e| CacheError::Db(e.to_string()))?;
        }

        htable
            .insert(host, ip.as_slice())
            .map_err(|e| CacheError::Db(e.to_string()))?;
        itable
            .insert(ip.as_slice(), host)
            .map_err(|e| CacheError::Db(e.to_string()))?;
        Ok(())
    }

    /// Deletes the lease associated with `ip` (and its forward `host -> ip` entry).
    pub fn del_by_ip(&self, ip: IpAddr) -> Result<(), CacheError> {
        let ip_bytes = ip_to_bytes(ip);
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        {
            let mut htable = write_txn
                .open_table(self.host_table)
                .map_err(|e| CacheError::Db(e.to_string()))?;
            let mut itable = write_txn
                .open_table(self.ip_table)
                .map_err(|e| CacheError::Db(e.to_string()))?;

            let old_host = itable
                .remove(ip_bytes.as_slice())
                .map_err(|e| CacheError::Db(e.to_string()))?
                .map(|g| g.value().to_string());
            if let Some(host) = old_host {
                let _ = htable
                    .remove(host.as_str())
                    .map_err(|e| CacheError::Db(e.to_string()))?;
            }
        }
        write_txn
            .commit()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        Ok(())
    }

    /// Removes all FakeIP leases in this address family (used by `POST /cache/fakeip/flush`).
    pub fn flush(&self) -> Result<(), CacheError> {
        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        self.clear_leases(&write_txn)?;
        write_txn
            .open_table(TABLE_FAKEIP_CURSOR)
            .map_err(|e| CacheError::Db(e.to_string()))?
            .remove(self.address_family)
            .map_err(|e| CacheError::Db(e.to_string()))?;
        write_txn
            .commit()
            .map_err(|e| CacheError::Db(e.to_string()))?;
        Ok(())
    }

    fn clear_leases(&self, txn: &WriteTransaction) -> Result<(), CacheError> {
        txn.open_table(self.host_table)
            .map_err(|e| CacheError::Db(e.to_string()))?
            .retain(|_, _| false)
            .map_err(|e| CacheError::Db(e.to_string()))?;
        txn.open_table(self.ip_table)
            .map_err(|e| CacheError::Db(e.to_string()))?
            .retain(|_, _| false)
            .map_err(|e| CacheError::Db(e.to_string()))
    }
}

#[derive(Debug)]
struct PersistentFakeIp {
    cache: Arc<CacheStore>,
    ipv6: bool,
}

impl PersistentFakeIp {
    fn store(&self) -> FakeIpStore<'_> {
        if self.ipv6 {
            self.cache.fakeip_v6()
        } else {
            self.cache.fakeip_v4()
        }
    }

    fn active_range(
        &self,
        range: &Range<IpAddr>,
    ) -> io::Result<RwLockReadGuard<'_, ActiveFakeIpRanges>> {
        let active = self
            .cache
            .active_fakeip_ranges
            .read()
            .expect("FakeIP ranges lock");
        let family = usize::from(self.ipv6);
        if let Some(ranges) = &active.ranges
            && (ranges[family].as_ref() != Some(range)
                || !std::ptr::eq(active.owners[family].as_ptr(), self))
        {
            return Err(io::Error::other("FakeIP pool changed during query"));
        }
        Ok(active)
    }
}

impl FakeIpLeaseStore for PersistentFakeIp {
    fn allocate(&self, host: &str, range: Range<IpAddr>) -> io::Result<IpAddr> {
        let _active_range = self.active_range(&range)?;
        let store = self.store();
        {
            let txn = store.db.begin_read().map_err(io::Error::other)?;
            let cursor = fakeip_cursor(
                &txn.open_table(TABLE_FAKEIP_CURSOR)
                    .map_err(io::Error::other)?,
                store.address_family,
            )?;
            if cursor.is_none_or(|cursor| range.contains(&cursor))
                && let Some(ip) = fakeip_by_host(
                    &txn.open_table(store.host_table).map_err(io::Error::other)?,
                    host,
                )?
                .filter(|ip| range.contains(ip))
            {
                return Ok(ip);
            }
        }

        let txn = store.db.begin_write().map_err(io::Error::other)?;
        let cursor = fakeip_cursor(
            &txn.open_table(TABLE_FAKEIP_CURSOR)
                .map_err(io::Error::other)?,
            store.address_family,
        )?;
        let cursor = match cursor {
            Some(ip) if !range.contains(&ip) => {
                store.clear_leases(&txn).map_err(io::Error::other)?;
                None
            }
            cursor => {
                let leases = txn.open_table(store.host_table).map_err(io::Error::other)?;
                if let Some(ip) = fakeip_by_host(&leases, host)?.filter(|ip| range.contains(ip)) {
                    return Ok(ip);
                }
                if cursor.is_some() {
                    cursor
                } else {
                    // Earlier cache databases could contain leases without a saved cursor.
                    let table = txn.open_table(store.ip_table).map_err(io::Error::other)?;
                    let start = ip_to_bytes(range.start);
                    let end = ip_to_bytes(range.end);
                    table
                        .range(start.as_slice()..end.as_slice())
                        .map_err(io::Error::other)?
                        .next_back()
                        .transpose()
                        .map_err(io::Error::other)?
                        .and_then(|(ip, _)| bytes_to_ip(ip.value()))
                }
            }
        };
        let next = cursor
            .map(next_fakeip)
            .filter(|ip| range.contains(ip))
            .unwrap_or(range.start);
        store
            .write_lease(&txn, host, next)
            .map_err(io::Error::other)?;
        txn.open_table(TABLE_FAKEIP_CURSOR)
            .map_err(io::Error::other)?
            .insert(store.address_family, ip_to_bytes(next).as_slice())
            .map_err(io::Error::other)?;
        txn.commit().map_err(io::Error::other)?;
        Ok(next)
    }

    fn lookup_ip(&self, ip: IpAddr, range: Range<IpAddr>) -> io::Result<Option<String>> {
        let _active_range = self.active_range(&range)?;
        let store = self.store();
        let txn = store.db.begin_read().map_err(io::Error::other)?;
        let cursor = fakeip_cursor(
            &txn.open_table(TABLE_FAKEIP_CURSOR)
                .map_err(io::Error::other)?,
            store.address_family,
        )?;
        if !range.contains(&ip) || cursor.is_some_and(|cursor| !range.contains(&cursor)) {
            return Ok(None);
        }
        let table = txn.open_table(store.ip_table).map_err(io::Error::other)?;
        Ok(table
            .get(ip_to_bytes(ip).as_slice())
            .map_err(io::Error::other)?
            .map(|entry| entry.value().to_string()))
    }

    fn flush(&self, range: Range<IpAddr>) -> io::Result<()> {
        let _active_range = self.active_range(&range)?;
        self.store().flush().map_err(io::Error::other)
    }
}

fn fakeip_cursor(
    table: &impl ReadableTable<u8, &'static [u8]>,
    address_family: u8,
) -> io::Result<Option<IpAddr>> {
    Ok(table
        .get(address_family)
        .map_err(io::Error::other)?
        .and_then(|value| bytes_to_ip(value.value())))
}

fn fakeip_by_host(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
    host: &str,
) -> io::Result<Option<IpAddr>> {
    Ok(table
        .get(host)
        .map_err(io::Error::other)?
        .and_then(|value| bytes_to_ip(value.value())))
}

fn next_fakeip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(ip) => Ipv4Addr::from_bits(ip.to_bits().saturating_add(1)).into(),
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits().saturating_add(1)).into(),
    }
}

fn ip_to_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

fn bytes_to_ip(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?))),
        16 => Some(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(bytes).ok()?,
        ))),
        _ => None,
    }
}

fn current_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn encode_storage_value(ts_nanos: u128, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(&ts_nanos.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_storage_value(raw: &[u8]) -> Option<(u128, &[u8])> {
    if raw.len() < 16 {
        return None;
    }
    let ts = u128::from_be_bytes(raw[0..16].try_into().ok()?);
    Some((ts, &raw[16..]))
}

#[cfg(test)]
mod tests {
    use mahoro_common::atomic::AtomicU64;
    use redb::ReadableTable;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;

    use super::{
        Arc, CacheStore, DEFAULT_CACHE_FILENAME, EtagWithHash, STORAGE_KEY_SIZE_LIMIT,
        STORAGE_SIZE_LIMIT, TABLE_STORAGE, encode_storage_value,
    };

    fn unique_temp_db(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "mahoro-cache-test-{label}-{}-{id}.redb",
            std::process::id()
        ))
    }

    #[test]
    fn selected_fakeip_storage_etag_and_subscription_roundtrip() {
        let path = unique_temp_db("roundtrip");
        let _ = std::fs::remove_file(&path);

        let store = CacheStore::open(&path).expect("open cache");

        // selected table + store-selected toggle
        store.set_selected("PROXY", "HK-01").unwrap();
        store.set_selected("Auto", "JP-02").unwrap();
        let selected = store.selected_map().unwrap();
        assert_eq!(selected.get("PROXY").map(String::as_str), Some("HK-01"));
        assert_eq!(selected.get("Auto").map(String::as_str), Some("JP-02"));

        store.set_store_selected(false);
        assert!(store.selected_map().unwrap().is_empty());
        store.set_selected("PROXY", "SHOULD-NOT-WRITE").unwrap();
        store.set_store_selected(true);
        assert_eq!(
            store
                .selected_map()
                .unwrap()
                .get("PROXY")
                .map(String::as_str),
            Some("HK-01")
        );

        // fakeip v4 & v6 bidirectional + flush
        let ip4 = IpAddr::V4(Ipv4Addr::new(198, 18, 0, 10));
        store.fakeip_v4().put_lease("example.com", ip4).unwrap();
        assert_eq!(
            store.fakeip_v4().get_by_host("example.com").unwrap(),
            Some(ip4)
        );
        assert_eq!(
            store.fakeip_v4().get_by_ip(ip4).unwrap().as_deref(),
            Some("example.com")
        );
        store.fakeip_v4().del_by_ip(ip4).unwrap();
        assert_eq!(store.fakeip_v4().get_by_host("example.com").unwrap(), None);

        let ip6 = IpAddr::V6("fc00::10".parse::<Ipv6Addr>().unwrap());
        store.fakeip_v6().put_lease("ipv6.example", ip6).unwrap();
        assert_eq!(
            store.fakeip_v6().get_by_host("ipv6.example").unwrap(),
            Some(ip6)
        );
        store.fakeip_v6().flush().unwrap();
        assert_eq!(store.fakeip_v6().get_by_host("ipv6.example").unwrap(), None);

        // storage table + eviction + limit checks
        store.set_storage("ui-theme", b"dark").unwrap();
        assert_eq!(
            store.get_storage("ui-theme").unwrap().as_deref(),
            Some(b"dark".as_slice())
        );
        let too_long_key = "k".repeat(STORAGE_KEY_SIZE_LIMIT + 1);
        assert!(store.set_storage(&too_long_key, b"x").is_err());
        let big_a = vec![b'a'; 600 * 1024];
        let big_b = vec![b'b'; 600 * 1024];
        store.set_storage("big-a", &big_a).unwrap();
        // Writing big_b (600 KiB) exceeds 1 MiB with big_a + ui-theme, so oldest entries evict.
        store.set_storage("big-b", &big_b).unwrap();
        assert_eq!(
            store.get_storage("big-b").unwrap().as_deref(),
            Some(big_b.as_slice())
        );
        assert!(store.get_storage("big-a").unwrap().is_none());
        assert!(
            store
                .set_storage("huge", &vec![0u8; STORAGE_SIZE_LIMIT + 1])
                .is_err()
        );
        store.delete_storage("big-b").unwrap();
        assert!(store.get_storage("big-b").unwrap().is_none());

        // etag & subscriptioninfo
        let etag = EtagWithHash {
            hash: [0xAB; 32],
            etag: "\"v1-etag\"".to_string(),
            updated_unix_secs: 1_700_000_000,
        };
        store
            .set_etag_with_hash("https://example.com/rules.mrs", &etag)
            .unwrap();
        assert_eq!(
            store
                .get_etag_with_hash("https://example.com/rules.mrs")
                .unwrap(),
            Some(etag)
        );
        store
            .set_subscription_info("airport-a", "upload=1; download=2; total=100")
            .unwrap();
        assert_eq!(
            store.get_subscription_info("airport-a").unwrap().as_deref(),
            Some("upload=1; download=2; total=100")
        );

        drop(store);

        // Reopen existing DB and verify persistence
        let reopened = CacheStore::open(&path).expect("reopen cache");
        assert_eq!(
            reopened
                .selected_map()
                .unwrap()
                .get("PROXY")
                .map(String::as_str),
            Some("HK-01")
        );
        drop(reopened);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn storage_reads_do_not_change_write_order_eviction() {
        let path = unique_temp_db("storage-eviction");
        let store = CacheStore::open(&path).unwrap();
        // Fixed timestamps, deliberately opposite to key order.
        let txn = store.db.begin_write().unwrap();
        {
            let mut table = txn.open_table(TABLE_STORAGE).unwrap();
            table
                .insert("z-old", encode_storage_value(1, b"a").as_slice())
                .unwrap();
            table
                .insert("a-new", encode_storage_value(2, b"b").as_slice())
                .unwrap();
        }
        txn.commit().unwrap();

        assert_eq!(store.get_storage("z-old").unwrap().unwrap(), b"a");
        assert_eq!(store.get_storage("missing").unwrap(), None);
        store
            .set_storage("large", &vec![0; STORAGE_SIZE_LIMIT - 1])
            .unwrap();
        assert_eq!(store.get_storage("z-old").unwrap(), None);
        assert_eq!(store.get_storage("a-new").unwrap().unwrap(), b"b");
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn clock_rollback_does_not_evict_newer_storage_writes_first() {
        let dir = tempfile::tempdir().unwrap();
        let store = CacheStore::open(dir.path().join(DEFAULT_CACHE_FILENAME)).unwrap();
        let txn = store.db.begin_write().unwrap();
        let future = super::current_unix_nanos() + 86_400_000_000_000;
        txn.open_table(TABLE_STORAGE)
            .unwrap()
            .insert("old", encode_storage_value(future, b"x").as_slice())
            .unwrap();
        txn.commit().unwrap();
        store.set_storage("new", b"y").unwrap();
        store
            .set_storage("large", &vec![0; STORAGE_SIZE_LIMIT - 1])
            .unwrap();
        assert!(store.get_storage("old").unwrap().is_none());
        assert_eq!(store.get_storage("new").unwrap().unwrap(), b"y");
    }

    #[test]
    fn stale_storage_cleanup_preserves_a_replacement() {
        let path = unique_temp_db("storage-cleanup");
        let store = CacheStore::open(&path).unwrap();
        let txn = store.db.begin_write().unwrap();
        {
            let mut table = txn.open_table(TABLE_STORAGE).unwrap();
            table.insert("bad", b"short".as_slice()).unwrap();
            table.insert("replaced", b"short".as_slice()).unwrap();
        }
        txn.commit().unwrap();

        assert!(store.get_storage("bad").is_err());
        {
            let snapshot = store.db.begin_read().unwrap();
            let table = snapshot.open_table(TABLE_STORAGE).unwrap();
            assert!(table.get("bad").unwrap().is_none());
            let stale = table.get("replaced").unwrap().unwrap();
            // Commit a legitimate write between the reader's snapshot and cleanup.
            store.set_storage("replaced", b"valid").unwrap();
            store
                .remove_storage_entry("replaced", Some(stale.value()))
                .unwrap();
        }
        assert_eq!(store.get_storage("replaced").unwrap().unwrap(), b"valid");
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_second_opener_cannot_detach_the_active_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DEFAULT_CACHE_FILENAME);
        let owner = CacheStore::open(&path).unwrap();
        owner.set_storage("before", b"one").unwrap();
        assert!(CacheStore::open(&path).is_err());
        owner.set_storage("after", b"two").unwrap();
        drop(owner);

        let reopened = CacheStore::open(&path).unwrap();
        assert_eq!(reopened.get_storage("before").unwrap().unwrap(), b"one");
        assert_eq!(reopened.get_storage("after").unwrap().unwrap(), b"two");
        assert!(!path.with_added_extension("corrupt").exists());
    }

    #[test]
    fn recovers_from_corrupted_cache_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DEFAULT_CACHE_FILENAME);
        let backup = path.with_added_extension("corrupt");
        let original = b"not a valid redb file at all";
        std::fs::write(&path, original).unwrap();

        let store = CacheStore::open(&path).expect("should recreate corrupt cache file");
        assert_eq!(std::fs::read(&backup).unwrap(), original);
        store.set_selected("GLOBAL", "DIRECT").unwrap();
        assert_eq!(
            store
                .selected_map()
                .unwrap()
                .get("GLOBAL")
                .map(String::as_str),
            Some("DIRECT")
        );
        drop(store);
        std::fs::write(&path, b"second damaged file").unwrap();
        assert!(CacheStore::open(&path).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"second damaged file");
        assert_eq!(std::fs::read(backup).unwrap(), original);
    }

    #[test]
    fn retired_fakeip_requests_cannot_replace_or_flush_the_active_range() {
        let path = unique_temp_db("fakeip-range");
        let store = Arc::new(CacheStore::open(&path).unwrap());
        let old = "198.18.0.4".parse::<IpAddr>().unwrap().."198.18.0.7".parse().unwrap();
        let current = "198.19.0.4".parse::<IpAddr>().unwrap().."198.19.0.7".parse().unwrap();
        let retired = store.persistent_fakeip(false);
        store.set_fakeip_ranges([Some(old.clone()), None]);
        let pool = store.persistent_fakeip(false);
        // Preparing a replacement is not publication.
        assert_eq!(
            retired.allocate("old.test", old.clone()).unwrap(),
            old.start
        );
        store.set_fakeip_ranges([Some(current.clone()), None]);
        assert_eq!(
            pool.allocate("new.test", current.clone()).unwrap(),
            current.start
        );
        assert!(retired.allocate("late.test", old.clone()).is_err());
        assert!(retired.flush(old.clone()).is_err());
        assert!(pool.flush(old).is_err());
        assert_eq!(
            pool.lookup_ip(current.start, current).unwrap().as_deref(),
            Some("new.test")
        );
        drop(retired);
        drop(pool);
        drop(store);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn retired_fakeip_handle_stays_retired_when_its_range_returns() {
        let path = unique_temp_db("fakeip-range-reuse");
        let store = Arc::new(CacheStore::open(&path).unwrap());
        let a = "198.18.0.4".parse::<IpAddr>().unwrap().."198.18.0.7".parse().unwrap();
        let b = "198.19.0.4".parse::<IpAddr>().unwrap().."198.19.0.7".parse().unwrap();
        let v6 = "fc00::4".parse::<IpAddr>().unwrap().."fc00::7".parse().unwrap();
        {
            let retired = store.persistent_fakeip(false);
            let unchanged = store.persistent_fakeip(true);
            store.set_fakeip_ranges([Some(a.clone()), Some(v6.clone())]);
            let middle = store.persistent_fakeip(false);
            store.set_fakeip_ranges([Some(b.clone()), Some(v6.clone())]);
            assert_eq!(middle.allocate("middle.test", b.clone()).unwrap(), b.start);

            let current = store.persistent_fakeip(false);
            store.set_fakeip_ranges([Some(a.clone()), Some(v6.clone())]);
            let ip = current.allocate("current.test", a.clone()).unwrap();
            // Even an old request that did no work before the reloads is stale.
            assert!(retired.lookup_ip(ip, a.clone()).is_err());
            assert!(retired.allocate("late.test", a.clone()).is_err());
            assert!(retired.flush(a.clone()).is_err());
            assert_eq!(
                current.lookup_ip(ip, a).unwrap().as_deref(),
                Some("current.test")
            );
            assert_eq!(unchanged.allocate("v6.test", v6.clone()).unwrap(), v6.start);
        }
        drop(store);
        std::fs::remove_file(path).unwrap();
    }
}
