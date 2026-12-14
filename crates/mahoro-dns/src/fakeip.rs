//! FakeIP CIDR address pool (IPv4 & IPv6) and `fake-ip-filter` matcher.
//!
//! Ported from `reference/mihomo/component/fakeip/{pool.go,memory.go}`.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::NonZeroUsize;
use std::ops::Range;
use std::sync::{Arc, Mutex};

use lru::LruCache;
use mahoro_common::metadata::Metadata;
use mahoro_rules::geodata::router::DomainMatcher;
use mahoro_rules::trie::{DomainError, DomainTrie};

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

#[derive(Debug, Clone)]
struct PoolState {
    offset: u128,
    cycle: bool,
    host_to_ip: LruCache<String, IpAddr>,
    ip_to_host: LruCache<IpAddr, String>,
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
    Memory(Mutex<PoolState>),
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

    /// Creates a new [`FakeIpPool`] for `cidr` with an optional maximum in-memory entry cap
    /// (`max_entries == 0` defaults to `1000`, matching mihomo's `fakeip.Options{Size: 1000}`).
    pub fn new(cidr: &str, max_entries: usize) -> Result<Self, FakeIpError> {
        let bounds = CidrBounds::parse(cidr)?;
        let cap = NonZeroUsize::new(max_entries).unwrap_or(NonZeroUsize::new(1000).unwrap());
        Ok(Self {
            bounds,
            storage: LeaseStorage::Memory(Mutex::new(PoolState {
                offset: bounds.first - 1,
                cycle: false,
                host_to_ip: LruCache::new(cap),
                ip_to_host: LruCache::new(cap),
            })),
        })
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
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        let state = match &self.storage {
            LeaseStorage::Memory(state) => state,
            LeaseStorage::Persistent(store) => {
                return store.allocate(&key, self.allocation_range());
            }
        };
        let mut state = state.lock().expect("fakeip pool lock poisoned");

        if let Some(&ip) = state.host_to_ip.get(&key) {
            state.ip_to_host.promote(&ip);
            return Ok(ip);
        }

        // Advance offset monotonically, wrapping to `first` before `last` (broadcast).
        state.offset += 1;
        if state.offset >= self.bounds.last {
            state.cycle = true;
            state.offset = self.bounds.first;
        }
        let ip = self.bounds.to_ip(state.offset);

        // Evict existing owner of `ip` if the ring has wrapped.
        if let Some(old_host) = state.ip_to_host.pop(&ip) {
            state.host_to_ip.pop(&old_host);
        }

        state.host_to_ip.put(key.clone(), ip);
        state.ip_to_host.put(ip, key);
        Ok(ip)
    }

    /// Reverse-looks up the domain name previously mapped to `ip`.
    #[must_use]
    pub fn look_back(&self, ip: IpAddr) -> Option<String> {
        match &self.storage {
            LeaseStorage::Memory(state) => {
                let mut state = state.lock().expect("fakeip pool lock poisoned");
                let host = state.ip_to_host.get(&ip)?.clone();
                state.host_to_ip.promote(&host);
                Some(host)
            }
            LeaseStorage::Persistent(store) => {
                store.lookup_ip(ip, self.allocation_range()).ok().flatten()
            }
        }
    }

    /// Returns `true` if `ip` currently has an active lease in the pool.
    #[must_use]
    pub fn exist(&self, ip: IpAddr) -> bool {
        match &self.storage {
            LeaseStorage::Memory(state) => state
                .lock()
                .expect("fakeip pool lock poisoned")
                .ip_to_host
                .contains(&ip),
            LeaseStorage::Persistent(store) => store
                .lookup_ip(ip, self.allocation_range())
                .is_ok_and(|host| host.is_some()),
        }
    }

    /// Copies the old pool's leases and carries its cursor forward for the same range.
    pub(crate) fn inherit_leases(&self, previous: &Self) {
        let (LeaseStorage::Memory(state), LeaseStorage::Memory(previous_state)) =
            (&self.storage, &previous.storage)
        else {
            return;
        };
        let previous_state = previous_state
            .lock()
            .expect("fakeip pool lock poisoned")
            .clone();
        let mut state = state.lock().expect("fakeip pool lock poisoned");
        state.host_to_ip = previous_state.host_to_ip;
        state.ip_to_host = previous_state.ip_to_host;
        if self.bounds == previous.bounds {
            state.offset = previous_state.offset;
            state.cycle = previous_state.cycle;
        }
    }

    /// Clears all leases and resets the allocation cursor (`POST /cache/fakeip/flush`).
    pub fn flush(&self) -> io::Result<()> {
        let state = match &self.storage {
            LeaseStorage::Memory(state) => state,
            LeaseStorage::Persistent(store) => return store.flush(self.allocation_range()),
        };
        let mut state = state.lock().expect("fakeip pool lock poisoned");
        state.host_to_ip.clear();
        state.ip_to_host.clear();
        state.cycle = false;
        state.offset = self.bounds.first - 1;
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
}
