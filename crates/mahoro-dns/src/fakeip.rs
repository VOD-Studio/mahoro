//! FakeIP CIDR address pool (IPv4 & IPv6) and `fake-ip-filter` matcher.
//!
//! Ported from `reference/mihomo/component/fakeip/{pool.go,memory.go}`.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arc_swap::ArcSwap;
use foldhash::fast::RandomState as FastRandomState;
use mahoro_common::atomic::AtomicU64;
use mahoro_common::metadata::Metadata;
use mahoro_rules::geodata::router::DomainMatcher;
use mahoro_rules::trie::{DomainError, DomainTrie};
use parking_lot::Mutex;

/// Default mihomo IPv4 FakeIP CIDR (`198.18.0.1/16`).
pub const DEFAULT_FAKEIP_RANGE_V4: &str = "198.18.0.1/16";
/// Default mihomo IPv6 FakeIP CIDR (`fc00::/18`).
pub const DEFAULT_FAKEIP_RANGE_V6: &str = "fc00::/18";

/// Error constructing a [`FakeIpPool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FakeIpError {
    /// CIDR string could not be parsed.
    InvalidCidr(String),
    /// Prefix is too small to hold gateway + reserved + at least two allocatable addresses.
    RangeTooSmall,
}

impl fmt::Display for FakeIpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCidr(s) => write!(f, "invalid fake-ip CIDR: {s}"),
            Self::RangeTooSmall => f.write_str("ipnet don't have valid ip"),
        }
    }
}

impl std::error::Error for FakeIpError {}

/// Filter mode for `dns.fake-ip-filter-mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FakeIpFilterMode {
    /// Domains matching the filter bypass FakeIP and resolve to real IPs (mihomo default).
    #[default]
    Blacklist,
    /// Only domains matching the filter receive FakeIPs; all others resolve to real IPs.
    Whitelist,
}

/// Evaluates whether a hostname should bypass FakeIP assignment (`dns.fake-ip-filter`).
#[derive(Default)]
pub struct FakeIpFilter {
    mode: FakeIpFilterMode,
    trie: DomainTrie<()>,
    matchers: Vec<Arc<dyn DomainMatcher>>,
    rules: Vec<FakeIpRule>,
}

impl fmt::Debug for FakeIpFilter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FakeIpFilter")
            .field("mode", &self.mode)
            .field("trie", &self.trie)
            .field("matchers", &self.matchers.len())
            .field("rules", &self.rules)
            .finish()
    }
}

type FakeIpRuleMatcher = dyn Fn(&mut Metadata) -> bool + Send + Sync;

pub struct FakeIpRule {
    use_real_ip: bool,
    matches: Box<FakeIpRuleMatcher>,
}

impl FakeIpRule {
    pub fn new(
        use_real_ip: bool,
        matches: impl Fn(&mut Metadata) -> bool + Send + Sync + 'static,
    ) -> Self {
        Self {
            use_real_ip,
            matches: Box::new(matches),
        }
    }
}

impl fmt::Debug for FakeIpRule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FakeIpRule")
            .field("use_real_ip", &self.use_real_ip)
            .finish_non_exhaustive()
    }
}

impl FakeIpFilter {
    /// Creates a new filter in the given [`FakeIpFilterMode`].
    #[must_use]
    pub fn new(mode: FakeIpFilterMode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    pub fn from_rules(rules: Vec<FakeIpRule>) -> Self {
        Self {
            rules,
            ..Self::default()
        }
    }

    /// Inserts a domain pattern (`*.lan`, `+.msftconnecttest.com`, `localhost.ptlogin2.qq.com`).
    pub fn insert(&mut self, pattern: &str) -> Result<(), DomainError> {
        self.trie.insert(pattern, ())
    }

    pub fn add_matcher(&mut self, matcher: Arc<dyn DomainMatcher>) {
        self.matchers.push(matcher);
    }

    /// Returns `true` when `host` should skip FakeIP and use real DNS resolution.
    #[must_use]
    pub fn should_skip(&self, host: &str) -> bool {
        if self.rules.is_empty() && self.matchers.is_empty() && self.trie.is_empty() {
            return matches!(self.mode, FakeIpFilterMode::Whitelist);
        }
        let host = host.trim_end_matches('.');
        if !self.rules.is_empty() {
            let mut metadata = Metadata {
                host: host.into(),
                ..Metadata::default()
            };
            return self
                .rules
                .iter()
                .find(|rule| (rule.matches)(&mut metadata))
                .is_some_and(|rule| rule.use_real_ip);
        }
        let matched = self.trie.search(host).is_some()
            || self
                .matchers
                .iter()
                .any(|matcher| matcher.apply_domain(host));
        match self.mode {
            FakeIpFilterMode::Blacklist => matched,
            FakeIpFilterMode::Whitelist => !matched,
        }
    }
}

/// Parsed CIDR range represented uniformly as inclusive `u128` bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CidrBounds {
    is_v6: bool,
    network: u128,
    gateway: u128,
    first: u128,
    last: u128,
}

impl CidrBounds {
    fn parse(cidr: &str) -> Result<Self, FakeIpError> {
        let (addr_str, prefix_str) = cidr
            .split_once('/')
            .ok_or_else(|| FakeIpError::InvalidCidr(cidr.to_string()))?;
        let ip: IpAddr = addr_str
            .parse()
            .map_err(|_| FakeIpError::InvalidCidr(cidr.to_string()))?;
        let prefix: u32 = prefix_str
            .parse()
            .map_err(|_| FakeIpError::InvalidCidr(cidr.to_string()))?;

        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(FakeIpError::InvalidCidr(cidr.to_string()));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - prefix)
                };
                let network = u128::from(u32::from(v4) & mask);
                let last = u128::from((u32::from(v4) & mask) | !mask);
                // Matches mihomo: gateway = network + 1, first = gateway + 3 (e.g. 198.18.0.4).
                let gateway = network + 1;
                let first = gateway + 3;
                if first >= last {
                    return Err(FakeIpError::RangeTooSmall);
                }
                Ok(Self {
                    is_v6: false,
                    network,
                    gateway,
                    first,
                    last,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(FakeIpError::InvalidCidr(cidr.to_string()));
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - prefix)
                };
                let network = u128::from(v6) & mask;
                let last = network | !mask;
                let gateway = network.checked_add(1).ok_or(FakeIpError::RangeTooSmall)?;
                let first = gateway.checked_add(3).ok_or(FakeIpError::RangeTooSmall)?;
                if first >= last {
                    return Err(FakeIpError::RangeTooSmall);
                }
                Ok(Self {
                    is_v6: true,
                    network,
                    gateway,
                    first,
                    last,
                })
            }
        }
    }

    fn to_ip(self, val: u128) -> IpAddr {
        if self.is_v6 {
            IpAddr::V6(Ipv6Addr::from(val))
        } else {
            IpAddr::V4(Ipv4Addr::from(val as u32))
        }
    }

    fn contains(self, ip: IpAddr) -> bool {
        match (self.is_v6, ip) {
            (false, IpAddr::V4(v4)) => {
                let n = u128::from(u32::from(v4));
                n >= self.network && n <= self.last
            }
            (true, IpAddr::V6(v6)) => {
                let n = u128::from(v6);
                n >= self.network && n <= self.last
            }
            _ => false,
        }
    }
}

thread_local! {
    static LOCAL_HIT_SEQ: Cell<u32> = const { Cell::new(0) };
}

#[inline]
fn next_hit_stamp(miss_epoch: &AtomicU64) -> u64 {
    let epoch = miss_epoch.load(Ordering::Acquire);
    let (epoch, seq) = LOCAL_HIT_SEQ.with(|cell| {
        let next = cell.get().wrapping_add(1);
        if next == 0 {
            let bumped = miss_epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
            cell.set(1);
            (bumped, 1)
        } else {
            cell.set(next);
            (epoch, next)
        }
    });
    (epoch << 32) | u64::from(seq)
}

// A packed stamp only retains the low 32 bits of the epoch. Compare elapsed
// ticks from the end of the current epoch, not raw stamps on either side of zero.
fn lease_age(epoch: u64, stamp: u64) -> u64 {
    ((epoch << 32) | u64::from(u32::MAX)).wrapping_sub(stamp)
}

#[inline]
fn normalize_host_stack<'a>(host: &'a str, buf: &'a mut [u8; 256]) -> Cow<'a, str> {
    let trimmed = host.trim_end_matches('.');
    let bytes = trimmed.as_bytes();
    if bytes.len() <= buf.len() && bytes.is_ascii() {
        let mut has_upper = false;
        for &b in bytes {
            if b.is_ascii_uppercase() {
                has_upper = true;
                break;
            }
        }
        if !has_upper {
            return Cow::Borrowed(trimmed);
        }
        for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = src.to_ascii_lowercase();
        }
        return Cow::Borrowed(
            std::str::from_utf8(&buf[..bytes.len()]).expect("ASCII bytes are valid UTF-8"),
        );
    }
    Cow::Owned(trimmed.to_ascii_lowercase())
}

/// Cache-line-aligned lease record shared between the writer state and wait-free read snapshots.
#[repr(align(64))]
#[derive(Debug)]
struct LeaseEntry {
    host: Arc<str>,
    ip: IpAddr,
    alive: AtomicBool,
    touched_seq: AtomicU64,
}

impl LeaseEntry {
    fn new(host: Arc<str>, ip: IpAddr, stamp: u64) -> Self {
        Self {
            host,
            ip,
            alive: AtomicBool::new(true),
            touched_seq: AtomicU64::new(stamp),
        }
    }
}

/// Immutable bidirectional lookup index published via `ArcSwap` for wait-free concurrent reads.
#[derive(Debug)]
struct LeaseSnapshot {
    by_host: HashMap<Arc<str>, u32, FastRandomState>,
    by_ip: HashMap<IpAddr, u32, FastRandomState>,
    entries: Box<[Arc<LeaseEntry>]>,
}

impl LeaseSnapshot {
    fn empty() -> Self {
        Self {
            by_host: HashMap::with_hasher(FastRandomState::default()),
            by_ip: HashMap::with_hasher(FastRandomState::default()),
            entries: Box::new([]),
        }
    }

    fn from_leases(leases: &[Arc<LeaseEntry>]) -> Self {
        let mut by_host =
            HashMap::with_capacity_and_hasher(leases.len(), FastRandomState::default());
        let mut by_ip = HashMap::with_capacity_and_hasher(leases.len(), FastRandomState::default());
        let mut entries = Vec::with_capacity(leases.len());
        for (idx, lease) in leases.iter().enumerate() {
            let idx32 = idx as u32;
            by_host.insert(Arc::clone(&lease.host), idx32);
            by_ip.insert(lease.ip, idx32);
            entries.push(Arc::clone(lease));
        }
        Self {
            by_host,
            by_ip,
            entries: entries.into_boxed_slice(),
        }
    }
}

#[derive(Debug)]
struct PoolState {
    cap: usize,
    offset: u128,
    cycle: bool,
    leases: Vec<Arc<LeaseEntry>>,
    host_to_idx: HashMap<Arc<str>, usize, FastRandomState>,
    ip_to_idx: HashMap<IpAddr, usize, FastRandomState>,
    unindexed_changes: usize,
    slow_hits: usize,
}

impl PoolState {
    fn new(cap: usize, offset: u128) -> Self {
        Self {
            cap,
            offset,
            cycle: false,
            leases: Vec::new(),
            host_to_idx: HashMap::with_hasher(FastRandomState::default()),
            ip_to_idx: HashMap::with_hasher(FastRandomState::default()),
            unindexed_changes: 0,
            slow_hits: 0,
        }
    }

    fn remove_at(&mut self, pos: usize) -> Arc<LeaseEntry> {
        let removed = self.leases.swap_remove(pos);
        removed.alive.store(false, Ordering::Release);
        self.host_to_idx.remove(&removed.host);
        self.ip_to_idx.remove(&removed.ip);
        if let Some(moved) = self.leases.get(pos) {
            self.host_to_idx.insert(Arc::clone(&moved.host), pos);
            self.ip_to_idx.insert(moved.ip, pos);
        }
        removed
    }

    fn evict_lru(&mut self, epoch: u64) {
        if let Some((pos, _)) =
            self.leases.iter().enumerate().max_by_key(|(_, lease)| {
                lease_age(epoch, lease.touched_seq.load(Ordering::Acquire))
            })
        {
            self.remove_at(pos);
        }
    }

    fn maybe_publish_snapshot(&mut self, mem: &MemoryPool, force: bool) {
        if self.unindexed_changes == 0 {
            return;
        }
        let should_publish = force
            || self.slow_hits >= 4
            || (self.leases.len() <= 64 && self.unindexed_changes >= 16)
            || (self.unindexed_changes >= 64 && self.unindexed_changes * 2 >= self.leases.len());
        if should_publish {
            let snap = Arc::new(LeaseSnapshot::from_leases(&self.leases));
            mem.snapshot.store(snap);
            mem.has_unindexed.store(false, Ordering::Release);
            self.unindexed_changes = 0;
            self.slow_hits = 0;
        }
    }
}

#[derive(Debug)]
struct MemoryPool {
    snapshot: ArcSwap<LeaseSnapshot>,
    miss_epoch: AtomicU64,
    has_unindexed: AtomicBool,
    keep_cursor_on_flush: bool,
    state: Mutex<PoolState>,
}

/// A persistent FakeIP store for one address family.
pub trait FakeIpLeaseStore: fmt::Debug + Send + Sync {
    /// Reuses an existing lease or commits both directions and the cursor atomically.
    fn allocate(&self, host: &str, range: Range<IpAddr>) -> io::Result<IpAddr>;
    fn lookup_ip(&self, ip: IpAddr, range: Range<IpAddr>) -> io::Result<Option<String>>;
    fn flush(&self, range: Range<IpAddr>) -> io::Result<()>;
}

#[derive(Debug)]
enum LeaseStorage {
    Memory(MemoryPool),
    Persistent(Arc<dyn FakeIpLeaseStore>),
}

/// Thread-safe FakeIP address pool supporting IPv4 and IPv6.
#[derive(Debug)]
pub struct FakeIpPool {
    bounds: CidrBounds,
    storage: LeaseStorage,
}

impl FakeIpPool {
    /// Check the reserved address space without opening a persistent store
    /// or allocating lease caches when DNS is disabled.
    pub fn validate_range(cidr: &str) -> Result<(), FakeIpError> {
        CidrBounds::parse(cidr).map(|_| ())
    }

    fn with_memory_offset(
        cidr: &str,
        max_entries: usize,
        offset: impl FnOnce(CidrBounds) -> u128,
        keep_cursor_on_flush: bool,
    ) -> Result<Self, FakeIpError> {
        let bounds = CidrBounds::parse(cidr)?;
        let cap = NonZeroUsize::new(max_entries)
            .unwrap_or(NonZeroUsize::new(1000).unwrap())
            .get();
        Ok(Self {
            bounds,
            storage: LeaseStorage::Memory(MemoryPool {
                snapshot: ArcSwap::from_pointee(LeaseSnapshot::empty()),
                miss_epoch: AtomicU64::new(0),
                has_unindexed: AtomicBool::new(false),
                keep_cursor_on_flush,
                state: Mutex::new(PoolState::new(cap, offset(bounds))),
            }),
        })
    }

    /// Creates a new [`FakeIpPool`] for `cidr` with an optional maximum in-memory entry cap
    /// (`max_entries == 0` defaults to `1000`, matching mihomo's `fakeip.Options{Size: 1000}`).
    pub fn new(cidr: &str, max_entries: usize) -> Result<Self, FakeIpError> {
        Self::with_memory_offset(cidr, max_entries, |bounds| bounds.first - 1, false)
    }

    /// Creates an ephemeral in-memory [`FakeIpPool`] starting from a random cursor inside the
    /// allocatable range so restarts and flushes do not deterministically reassign low slots still
    /// cached by OS or container clients.
    pub fn new_randomized(cidr: &str, max_entries: usize) -> Result<Self, FakeIpError> {
        Self::with_memory_offset(
            cidr,
            max_entries,
            |bounds| {
                let span = bounds.last - bounds.first;
                (bounds.first - 1) + rand::random_range(0..span)
            },
            true,
        )
    }

    /// Uses the daemon's durable store for this address family.
    pub fn persistent(cidr: &str, store: Arc<dyn FakeIpLeaseStore>) -> Result<Self, FakeIpError> {
        Ok(Self {
            bounds: CidrBounds::parse(cidr)?,
            storage: LeaseStorage::Persistent(store),
        })
    }

    pub(crate) fn is_persistent(&self) -> bool {
        matches!(self.storage, LeaseStorage::Persistent(_))
    }

    pub(crate) fn allocation_range(&self) -> Range<IpAddr> {
        self.bounds.to_ip(self.bounds.first)..self.bounds.to_ip(self.bounds.last)
    }

    /// Returns the gateway IP (`network + 1`, e.g. `198.18.0.1`).
    #[must_use]
    pub fn gateway(&self) -> IpAddr {
        self.bounds.to_ip(self.bounds.gateway)
    }

    /// Returns the broadcast / last IP in the CIDR range.
    #[must_use]
    pub fn broadcast(&self) -> IpAddr {
        self.bounds.to_ip(self.bounds.last)
    }

    /// Returns `true` if `ip` falls anywhere inside this pool's CIDR range.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.bounds.contains(ip)
    }

    /// Allocates or retrieves the FakeIP assigned to `host` (case-insensitive per RFC 4343).
    pub fn lookup(&self, host: &str) -> io::Result<IpAddr> {
        let mut stack_buf = [0u8; 256];
        let key = normalize_host_stack(host, &mut stack_buf);
        let mem = match &self.storage {
            LeaseStorage::Memory(mem) => mem,
            LeaseStorage::Persistent(store) => {
                return store.allocate(&key, self.allocation_range());
            }
        };

        // Wait-free read path via immutable snapshot.
        {
            let snap = mem.snapshot.load();
            if let Some(&idx) = snap.by_host.get(key.as_ref()) {
                let entry = &snap.entries[idx as usize];
                if entry.alive.load(Ordering::Acquire) {
                    let stamp = next_hit_stamp(&mem.miss_epoch);
                    entry.touched_seq.store(stamp, Ordering::Release);
                    if entry.alive.load(Ordering::Acquire) {
                        return Ok(entry.ip);
                    }
                }
            }
        }

        let mut state = mem.state.lock();
        if let Some(&pos) = state.host_to_idx.get(key.as_ref()) {
            let lease = &state.leases[pos];
            let stamp = next_hit_stamp(&mem.miss_epoch);
            lease.touched_seq.store(stamp, Ordering::Release);
            let ip = lease.ip;
            state.slow_hits += 1;
            state.maybe_publish_snapshot(mem, false);
            return Ok(ip);
        }

        // Advance offset monotonically, wrapping to `first` before `last` (broadcast).
        state.offset += 1;
        if state.offset >= self.bounds.last {
            state.cycle = true;
            state.offset = self.bounds.first;
        }
        let ip = self.bounds.to_ip(state.offset);

        // Publish that unindexed state exists before mutating leases.
        mem.has_unindexed.store(true, Ordering::Release);

        // Evict existing owner of `ip` if the ring has wrapped.
        if let Some(&old_pos) = state.ip_to_idx.get(&ip) {
            state.remove_at(old_pos);
        }
        // Evict least-recently-used entry if at capacity.
        while state.leases.len() >= state.cap {
            state.evict_lru(mem.miss_epoch.load(Ordering::Acquire));
        }

        let epoch = mem
            .miss_epoch
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        let host_arc: Arc<str> = Arc::from(key.as_ref());
        let lease = Arc::new(LeaseEntry::new(Arc::clone(&host_arc), ip, epoch << 32));
        let pos = state.leases.len();
        state.leases.push(lease);
        state.host_to_idx.insert(host_arc, pos);
        state.ip_to_idx.insert(ip, pos);
        state.unindexed_changes += 1;
        state.maybe_publish_snapshot(mem, false);
        Ok(ip)
    }

    /// Reverse-looks up the domain name previously mapped to `ip`.
    #[must_use]
    pub fn look_back(&self, ip: IpAddr) -> Option<String> {
        let mem = match &self.storage {
            LeaseStorage::Memory(mem) => mem,
            LeaseStorage::Persistent(store) => {
                return store.lookup_ip(ip, self.allocation_range()).ok().flatten();
            }
        };

        // Wait-free read path via immutable snapshot.
        {
            let unindexed = mem.has_unindexed.load(Ordering::Acquire);
            let snap = mem.snapshot.load();
            if let Some(&idx) = snap.by_ip.get(&ip) {
                let entry = &snap.entries[idx as usize];
                if entry.alive.load(Ordering::Acquire) {
                    let stamp = next_hit_stamp(&mem.miss_epoch);
                    entry.touched_seq.store(stamp, Ordering::Release);
                    if entry.alive.load(Ordering::Acquire) {
                        return Some(entry.host.to_string());
                    }
                }
            } else if !unindexed {
                return None;
            }
        }

        let mut state = mem.state.lock();
        let &pos = state.ip_to_idx.get(&ip)?;
        let lease = &state.leases[pos];
        let stamp = next_hit_stamp(&mem.miss_epoch);
        lease.touched_seq.store(stamp, Ordering::Release);
        let host = lease.host.to_string();
        state.slow_hits += 1;
        state.maybe_publish_snapshot(mem, false);
        Some(host)
    }

    /// Returns `true` if `ip` currently has an active lease in the pool.
    #[must_use]
    pub fn exist(&self, ip: IpAddr) -> bool {
        let mem = match &self.storage {
            LeaseStorage::Memory(mem) => mem,
            LeaseStorage::Persistent(store) => {
                return store
                    .lookup_ip(ip, self.allocation_range())
                    .is_ok_and(|host| host.is_some());
            }
        };

        let unindexed = mem.has_unindexed.load(Ordering::Acquire);
        let snap = mem.snapshot.load();
        if let Some(&idx) = snap.by_ip.get(&ip) {
            if snap.entries[idx as usize].alive.load(Ordering::Acquire) {
                return true;
            }
        } else if !unindexed {
            return false;
        }
        mem.state.lock().ip_to_idx.contains_key(&ip)
    }

    /// Copies the old pool's leases and carries its cursor forward for the same range.
    pub(crate) fn inherit_leases(&self, previous: &Self) {
        let (LeaseStorage::Memory(mem), LeaseStorage::Memory(prev_mem)) =
            (&self.storage, &previous.storage)
        else {
            return;
        };
        let (prev_leases, prev_offset, prev_cycle, prev_epoch) = {
            let prev_state = prev_mem.state.lock();
            let leases: Vec<(Arc<str>, IpAddr, u64)> = prev_state
                .leases
                .iter()
                .map(|lease| {
                    (
                        Arc::clone(&lease.host),
                        lease.ip,
                        lease.touched_seq.load(Ordering::Acquire),
                    )
                })
                .collect();
            (
                leases,
                prev_state.offset,
                prev_state.cycle,
                prev_mem.miss_epoch.load(Ordering::Acquire),
            )
        };
        let mut state = mem.state.lock();
        for lease in state.leases.drain(..) {
            lease.alive.store(false, Ordering::Release);
        }
        state.host_to_idx.clear();
        state.ip_to_idx.clear();

        let mut items = prev_leases;
        if items.len() > state.cap {
            // Keep the most recently touched entries up to `state.cap`.
            items.sort_unstable_by_key(|&(_, _, stamp)| lease_age(prev_epoch, stamp));
            items.truncate(state.cap);
        }
        for (host, ip, stamp) in items {
            let pos = state.leases.len();
            state
                .leases
                .push(Arc::new(LeaseEntry::new(Arc::clone(&host), ip, stamp)));
            state.host_to_idx.insert(host, pos);
            state.ip_to_idx.insert(ip, pos);
        }
        if self.bounds == previous.bounds {
            state.offset = prev_offset;
            state.cycle = prev_cycle;
        }
        // All old entries were retired; use the inherited stamps' clock, even after wrap.
        mem.miss_epoch.store(prev_epoch, Ordering::Release);
        state.unindexed_changes = state.leases.len().max(1);
        state.maybe_publish_snapshot(mem, true);
    }

    /// Clears all leases and resets the allocation cursor (`POST /cache/fakeip/flush`).
    pub fn flush(&self) -> io::Result<()> {
        let mem = match &self.storage {
            LeaseStorage::Memory(mem) => mem,
            LeaseStorage::Persistent(store) => return store.flush(self.allocation_range()),
        };
        let mut state = mem.state.lock();
        for lease in state.leases.drain(..) {
            lease.alive.store(false, Ordering::Release);
        }
        state.host_to_idx.clear();
        state.ip_to_idx.clear();
        state.cycle = false;
        if !mem.keep_cursor_on_flush {
            state.offset = self.bounds.first - 1;
        }
        state.unindexed_changes = 0;
        state.slow_hits = 0;
        mem.snapshot.store(Arc::new(LeaseSnapshot::empty()));
        mem.has_unindexed.store(false, Ordering::Release);
        mem.miss_epoch.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{
        DEFAULT_FAKEIP_RANGE_V4, DEFAULT_FAKEIP_RANGE_V6, FakeIpFilter, FakeIpFilterMode,
        FakeIpPool,
    };

    #[test]
    fn eviction_and_shrinking_reload_keep_recent_leases_across_epoch_wrap() {
        for last in [u64::from(u32::MAX), u64::MAX] {
            let pool = FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 2).unwrap();
            let super::LeaseStorage::Memory(mem) = &pool.storage else {
                unreachable!()
            };
            mem.miss_epoch.store(last - 1, super::Ordering::Release);
            let old = pool.lookup("old.test").unwrap();
            let new = pool.lookup("new.test").unwrap();

            let smaller = FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 1).unwrap();
            smaller.inherit_leases(&pool);
            assert_eq!(smaller.look_back(new).as_deref(), Some("new.test"));
            assert!(!smaller.exist(old));

            let latest = pool.lookup("latest.test").unwrap();
            assert!(!pool.exist(old));
            assert!(pool.exist(new) && pool.exist(latest));
            assert_eq!(pool.lookup("new.test").unwrap(), new);
            pool.lookup("next.test").unwrap();
            assert!(pool.exist(new));
            assert!(!pool.exist(latest));
        }
    }

    #[test]
    fn ipv4_and_ipv6_pool_allocation_wrapping_and_eviction() {
        let pool = FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 2).unwrap();
        assert_eq!(pool.gateway(), IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)));
        assert_eq!(
            pool.broadcast(),
            IpAddr::V4(Ipv4Addr::new(198, 18, 255, 255))
        );

        let ip1 = pool.lookup("Example.COM").unwrap();
        assert_eq!(ip1, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 4)));
        assert_eq!(pool.lookup("example.com.").unwrap(), ip1);
        assert_eq!(pool.look_back(ip1).as_deref(), Some("example.com"));
        assert!(pool.contains(ip1));

        let ip2 = pool.lookup("two.example").unwrap();
        assert_eq!(ip2, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5)));

        // Cap is 2, so allocating a 3rd evicts `example.com`.
        let ip3 = pool.lookup("three.example").unwrap();
        assert_eq!(ip3, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 6)));
        assert!(!pool.exist(ip1));
        assert!(pool.exist(ip2));
        assert!(pool.exist(ip3));

        pool.flush().unwrap();
        assert!(!pool.exist(ip3));
        assert_eq!(pool.lookup("fresh.example").unwrap(), ip1);

        // IPv6 pool check
        let pool6 = FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V6, 16).unwrap();
        assert_eq!(
            pool6.gateway(),
            IpAddr::V6("fc00::1".parse::<Ipv6Addr>().unwrap())
        );
        let v6_first = pool6.lookup("v6.example").unwrap();
        assert_eq!(v6_first, IpAddr::V6("fc00::4".parse::<Ipv6Addr>().unwrap()));
        assert_eq!(pool6.look_back(v6_first).as_deref(), Some("v6.example"));
    }

    #[test]
    fn fakeip_activity_in_either_direction_refreshes_both_indexes() {
        let pool = FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 2).unwrap();
        let first = pool.lookup("first.test").unwrap();
        let second = pool.lookup("second.test").unwrap();
        assert_eq!(pool.lookup("first.test").unwrap(), first);
        let third = pool.lookup("third.test").unwrap();
        assert!(!pool.exist(second));
        assert_eq!(pool.look_back(first).as_deref(), Some("first.test"));
        pool.lookup("fourth.test").unwrap();
        assert!(pool.exist(first));
        assert!(!pool.exist(third));
    }

    #[test]
    fn fakeip_filter_blacklist_and_whitelist_modes() {
        let mut bl = FakeIpFilter::new(FakeIpFilterMode::Blacklist);
        bl.insert("*.lan").unwrap();
        bl.insert("+.msftconnecttest.com").unwrap();
        assert!(bl.should_skip("printer.lan"));
        assert!(bl.should_skip("msftconnecttest.com"));
        assert!(bl.should_skip("www.msftconnecttest.com"));
        assert!(!bl.should_skip("google.com"));

        let mut wl = FakeIpFilter::new(FakeIpFilterMode::Whitelist);
        wl.insert("+.openai.com").unwrap();
        assert!(!wl.should_skip("api.openai.com"));
        assert!(wl.should_skip("example.com"));
    }

    #[test]
    fn snapshot_preserves_lru_eviction_and_concurrent_consistency() {
        let pool = std::sync::Arc::new(FakeIpPool::new(DEFAULT_FAKEIP_RANGE_V4, 64).unwrap());
        let mut expected = Vec::new();
        for i in 0..64 {
            let host = format!("Host{i}.Example.COM");
            let ip = pool.lookup(&host).unwrap();
            expected.push((format!("host{i}.example.com"), ip));
        }
        // Trigger snapshot publication and verify concurrent lookups + lookbacks.
        std::thread::scope(|scope| {
            for t in 0..4 {
                let pool = std::sync::Arc::clone(&pool);
                let expected = &expected;
                scope.spawn(move || {
                    for round in 0..32 {
                        let idx = (t * 7 + round) % expected.len();
                        let (host, ip) = &expected[idx];
                        assert_eq!(pool.lookup(host).unwrap(), *ip);
                        assert_eq!(pool.look_back(*ip).as_deref(), Some(host.as_str()));
                        assert!(pool.exist(*ip));
                    }
                });
            }
        });

        // Refresh host 0, then insert a 65th host: host 0 must survive while an older entry is evicted.
        assert_eq!(pool.lookup("host0.example.com").unwrap(), expected[0].1);
        let extra = pool.lookup("overflow.example.com").unwrap();
        assert!(pool.exist(expected[0].1));
        assert!(pool.exist(extra));

        pool.flush().unwrap();
        assert!(!pool.exist(expected[0].1));
        assert_eq!(pool.look_back(expected[0].1), None);
    }

    #[test]
    fn randomized_pool_stays_in_bounds_wraps_and_advances_past_flushed_slots() {
        // 小范围 /29（仅 3 个可分配槽位 .4..=.6）验证任意随机起点都能覆盖全槽且不分配网关/广播。
        let small = FakeIpPool::new_randomized("198.18.0.1/29", 8).unwrap();
        let mut seen = std::collections::HashSet::new();
        for i in 0..3 {
            let ip = small.lookup(&format!("small{i}.test")).unwrap();
            assert!(small.contains(ip));
            assert_ne!(ip, small.gateway());
            assert_ne!(ip, small.broadcast());
            assert!(seen.insert(ip));
        }
        assert_eq!(seen.len(), 3);

        // /16 多次重启不应固定从 198.18.0.4 起步，且 flush 后继续前进而不立即复用刚释放的槽位。
        let first_ips: std::collections::HashSet<_> = (0..8)
            .map(|_| {
                let pool = FakeIpPool::new_randomized(DEFAULT_FAKEIP_RANGE_V4, 64).unwrap();
                let ip = pool.lookup("boot.test").unwrap();
                assert!(pool.contains(ip) && ip != pool.gateway() && ip != pool.broadcast());
                ip
            })
            .collect();
        assert!(first_ips.len() > 1);

        let pool = FakeIpPool::new_randomized(DEFAULT_FAKEIP_RANGE_V4, 64).unwrap();
        let before: std::collections::HashSet<_> = (0..16)
            .map(|i| pool.lookup(&format!("before{i}.test")).unwrap())
            .collect();
        pool.flush().unwrap();
        for ip in &before {
            assert!(!pool.exist(*ip));
            assert_eq!(pool.look_back(*ip), None);
        }
        for i in 0..16 {
            let after = pool.lookup(&format!("after{i}.test")).unwrap();
            assert!(!before.contains(&after), "flushed FakeIP {after} reused");
        }

        let pool6 = FakeIpPool::new_randomized(DEFAULT_FAKEIP_RANGE_V6, 16).unwrap();
        let ip6 = pool6.lookup("v6.test").unwrap();
        assert!(pool6.contains(ip6) && ip6 != pool6.gateway() && ip6 != pool6.broadcast());
        assert_eq!(pool6.look_back(ip6).as_deref(), Some("v6.test"));
    }
}
